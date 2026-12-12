// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

// module.cpp - a PKCS#11 3.2 module (Cryptoki) for the token applets, one per
// algorithm (token/mlkem, token/ec, token/hss).
//
// One slot, holding one token: the card, with whichever of the applets it
// has. They share the card's GlobalPlatform PIN, so one C_Login serves all.
// Their keys are fixed objects that exist once they have been made on the card:
//   handle 1, 2  ML-KEM-1024 public / private  CKM_ML_KEM_KEY_PAIR_GEN, CKM_ML_KEM (decapsulate)
//   handle 3, 4  P-384 public / private     CKM_EC_KEY_PAIR_GEN, CKM_ECDH1_DERIVE
//   handle 5, 6  HSS public / private key   CKM_HSS_KEY_PAIR_GEN, CKM_HSS (sign)
// Only the mechanisms of the applets on the card are offered. Shared secrets
// from C_DecapsulateKey and C_DeriveKey become session objects (generic
// secret keys) held in this process.
//
// Which card: the first card with a token applet in a PC/SC reader (pcsc.cpp),
// found when the module is initialized; the slot holds no token if there is
// none. A card put in later is seen after C_Finalize and C_Initialize.
//   PQCTOKEN_READER         only readers whose name contains this
// For tests, the jCardSim simulator instead, chosen by environment variables:
//   PQCTOKEN_SIM_CLASSPATH  class path with TokenSimHost, the applets and jCardSim
//   PQCTOKEN_SIM_INSTALL    the applets to install, comma-separated, each
//                           <applet>:<install parameters in hex> with <applet>
//                           ec, mlkem or hss (the PIN may be among them)
//   PQCTOKEN_JAVA           the java command (default: java)
//
// Not supported: encryption, digests, verification, encapsulation (all
// public-key operations a host does itself), C_InitToken and C_SetPIN, more
// than one key of a kind, token objects made by the application.

#include "pqc_pkcs11.h"
#include "token_card.hpp"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#define PQC_EXPORT extern "C" __attribute__((visibility("default")))

using pqctoken::Bytes;
using pqctoken::CardRefused;
using pqctoken::TokenCard;
using pqctoken::TokenInfo;
using pqctoken::TransportError;

namespace
{
    constexpr CK_SLOT_ID kSlot = 0;
    constexpr CK_OBJECT_HANDLE kKemPublic = 1, kKemPrivate = 2, kEcPublic = 3, kEcPrivate = 4, kHssPublic = 5,
                               kHssPrivate = 6, kFirstSecret = 100;
    // secp384r1 as a DER object identifier, the CKA_EC_PARAMS of a P-384 key.
    constexpr std::uint8_t kP384Oid[] = {0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22};
    constexpr std::string_view kInterfaceName = "PKCS 11";

    // A failure that becomes a CK_RV.
    struct Rv
    {
        CK_RV rv;
    };

    struct Secret
    {
        Bytes value;
        CK_SESSION_HANDLE session = 0;
        bool sensitive = false;
        bool extractable = true;
        Bytes label;
    };

    struct Session
    {
        CK_FLAGS flags = 0;
        std::optional<std::vector<CK_OBJECT_HANDLE>> found; // an active search
        std::size_t found_at = 0;
        bool signing = false;
        Bytes to_sign;
    };

    struct State
    {
        bool initialized = false;
        std::unique_ptr<TokenCard> card; // null: no token in the slot
        std::map<CK_SESSION_HANDLE, Session> sessions;
        CK_SESSION_HANDLE next_session = 1;
        bool logged_in = false;
        std::map<CK_OBJECT_HANDLE, Secret> secrets;
        CK_OBJECT_HANDLE next_secret = kFirstSecret;
        // Public keys read from the card once.
        Bytes hss_pub, kem_pub, ec_pub;
    };

    std::mutex g_lock;
    State g;

    // ── helpers ──────────────────────────────────────────────────────────────────

    void Pad(CK_UTF8CHAR *dst, std::size_t n, std::string_view text)
    {
        std::memset(dst, ' ', n);
        std::memcpy(dst, text.data(), std::min(n, text.size()));
    }

    CK_RV FromCard(const CardRefused &e)
    {
        const std::uint16_t sw = e.sw();
        if ((sw & 0xfff0) == 0x63c0)
            return CKR_PIN_INCORRECT;
        switch (sw)
        {
        case 0x6982:
            return CKR_USER_NOT_LOGGED_IN;
        case 0x6983:
            return CKR_PIN_LOCKED;
        case 0x6985:
            return CKR_USER_PIN_NOT_INITIALIZED; // the card has no PIN yet
        case 0x69a0:
            return CKR_KEY_HANDLE_INVALID;
        case 0x69a1:
            return CKR_ACTION_PROHIBITED; // the token holds one key of each kind
        case 0x69a3:
            return CKR_KEY_EXHAUSTED;
        case 0x6a80:
            return CKR_DATA_INVALID;
        default:
            return CKR_DEVICE_ERROR;
        }
    }

    // Runs `body` under the lock, after the checks every function shares, and
    // turns exceptions into return values.
    template <typename F>
    CK_RV Guarded(F body)
    {
        try
        {
            std::lock_guard<std::mutex> lock(g_lock);
            if (!g.initialized)
                return CKR_CRYPTOKI_NOT_INITIALIZED;
            return body();
        }
        catch (const Rv &r)
        {
            return r.rv;
        }
        catch (const CardRefused &e)
        {
            return FromCard(e);
        }
        catch (const TransportError &)
        {
            return CKR_DEVICE_ERROR;
        }
        catch (const std::bad_alloc &)
        {
            return CKR_HOST_MEMORY;
        }
        catch (...)
        {
            return CKR_GENERAL_ERROR;
        }
    }

    TokenCard &Card()
    {
        if (!g.card)
            throw Rv{CKR_TOKEN_NOT_PRESENT};
        return *g.card;
    }

    void RequireSlot(CK_SLOT_ID slot)
    {
        if (slot != kSlot)
            throw Rv{CKR_SLOT_ID_INVALID};
    }

    Session &RequireSession(CK_SESSION_HANDLE h)
    {
        const auto it = g.sessions.find(h);
        if (it == g.sessions.end())
            throw Rv{CKR_SESSION_HANDLE_INVALID};
        return it->second;
    }

    // ── objects ──────────────────────────────────────────────────────────────────

    Bytes Ulong(CK_ULONG v)
    {
        Bytes b(sizeof v);
        std::memcpy(b.data(), &v, sizeof v);
        return b;
    }

    Bytes Bool(bool v) { return Bytes{static_cast<std::uint8_t>(v ? CK_TRUE : CK_FALSE)}; }

    Bytes Text(std::string_view s) { return Bytes(s.begin(), s.end()); }

    // An object's attributes: value bytes, or nothing for one that is sensitive.
    using Attributes = std::map<CK_ATTRIBUTE_TYPE, std::optional<Bytes>>;

    bool ObjectExists(CK_OBJECT_HANDLE h, const TokenInfo &info)
    {
        switch (h)
        {
        case kHssPublic:
        case kHssPrivate:
            return info.has_hss;
        case kKemPublic:
        case kKemPrivate:
            return info.has_mlkem;
        case kEcPublic:
        case kEcPrivate:
            return info.has_ec;
        default:
            return g.secrets.contains(h);
        }
    }

    bool IsPrivateObject(CK_OBJECT_HANDLE h) { return h == kHssPrivate || h == kKemPrivate || h == kEcPrivate; }

    Attributes AttributesOf(CK_OBJECT_HANDLE h, const TokenInfo &info)
    {
        Attributes a;
        if (const auto s = g.secrets.find(h); s != g.secrets.end())
        {
            a[CKA_CLASS] = Ulong(CKO_SECRET_KEY);
            a[CKA_KEY_TYPE] = Ulong(CKK_GENERIC_SECRET);
            a[CKA_TOKEN] = Bool(false);
            a[CKA_PRIVATE] = Bool(false);
            a[CKA_LABEL] = s->second.label;
            a[CKA_SENSITIVE] = Bool(s->second.sensitive);
            a[CKA_EXTRACTABLE] = Bool(s->second.extractable);
            a[CKA_VALUE_LEN] = Ulong(s->second.value.size());
            a[CKA_LOCAL] = Bool(false);
            if (s->second.sensitive || !s->second.extractable)
                a[CKA_VALUE] = std::nullopt;
            else
                a[CKA_VALUE] = s->second.value;
            return a;
        }
        const bool is_private = IsPrivateObject(h);
        a[CKA_CLASS] = Ulong(is_private ? CKO_PRIVATE_KEY : CKO_PUBLIC_KEY);
        a[CKA_TOKEN] = Bool(true);
        a[CKA_PRIVATE] = Bool(is_private);
        a[CKA_LOCAL] = Bool(true);
        a[CKA_MODIFIABLE] = Bool(false);
        if (is_private)
        {
            a[CKA_SENSITIVE] = Bool(true);
            a[CKA_ALWAYS_SENSITIVE] = Bool(true);
            a[CKA_EXTRACTABLE] = Bool(false);
            a[CKA_NEVER_EXTRACTABLE] = Bool(true);
            a[CKA_VALUE] = std::nullopt;
        }
        switch (h)
        {
        case kHssPublic:
        case kHssPrivate:
            a[CKA_KEY_TYPE] = Ulong(CKK_HSS);
            a[CKA_ID] = Bytes{3};
            a[CKA_LABEL] = Text("HSS signing key");
            a[CKA_KEY_GEN_MECHANISM] = Ulong(CKM_HSS_KEY_PAIR_GEN);
            a[CKA_HSS_LEVELS] = Ulong(1);
            a[CKA_HSS_LMS_TYPE] = Ulong(info.lms_height == 10 ? 6 : 5);
            a[CKA_HSS_LMOTS_TYPE] = Ulong(info.winternitz == 8 ? 4 : 3);
            if (h == kHssPublic)
            {
                a[CKA_VALUE] = g.hss_pub;
                a[CKA_VERIFY] = Bool(true);
            }
            else
            {
                a[CKA_SIGN] = Bool(true);
                a[CKA_HSS_KEYS_REMAINING] = Ulong(info.signatures - info.next_signature);
            }
            break;
        case kKemPublic:
        case kKemPrivate:
            a[CKA_KEY_TYPE] = Ulong(CKK_ML_KEM);
            a[CKA_ID] = Bytes{1};
            a[CKA_LABEL] = Text("ML-KEM-1024 key");
            a[CKA_KEY_GEN_MECHANISM] = Ulong(CKM_ML_KEM_KEY_PAIR_GEN);
            a[CKA_PARAMETER_SET] = Ulong(CKP_ML_KEM_1024);
            if (h == kKemPublic)
            {
                a[CKA_VALUE] = g.kem_pub;
                a[CKA_ENCAPSULATE] = Bool(true);
            }
            else
                a[CKA_DECAPSULATE] = Bool(true);
            break;
        case kEcPublic:
        case kEcPrivate:
            a[CKA_KEY_TYPE] = Ulong(CKK_EC);
            a[CKA_ID] = Bytes{2};
            a[CKA_LABEL] = Text("P-384 key");
            a[CKA_KEY_GEN_MECHANISM] = Ulong(CKM_EC_KEY_PAIR_GEN);
            a[CKA_EC_PARAMS] = Bytes(std::begin(kP384Oid), std::end(kP384Oid));
            if (h == kEcPublic)
            {
                // DER OCTET STRING around the uncompressed point.
                Bytes point{0x04, static_cast<std::uint8_t>(g.ec_pub.size())};
                point.insert(point.end(), g.ec_pub.begin(), g.ec_pub.end());
                a[CKA_EC_POINT] = point;
            }
            else
                a[CKA_DERIVE] = Bool(true);
            break;
        default:
            throw Rv{CKR_OBJECT_HANDLE_INVALID};
        }
        return a;
    }

    // The card's state, with the public keys read once they exist.
    TokenInfo Refresh()
    {
        const TokenInfo info = Card().Info();
        if (info.has_hss && g.hss_pub.empty())
            g.hss_pub = Card().HssPublicKey();
        if (info.has_mlkem && g.kem_pub.empty())
            g.kem_pub = Card().MlKemPublicKey();
        if (info.has_ec && g.ec_pub.empty())
            g.ec_pub = Card().EcPublicKey();
        g.logged_in = info.pin_verified;
        return info;
    }

    // An object the caller may see: private ones only after login.
    void RequireObject(CK_OBJECT_HANDLE h, const TokenInfo &info)
    {
        if (!ObjectExists(h, info) || (IsPrivateObject(h) && !g.logged_in))
            throw Rv{CKR_OBJECT_HANDLE_INVALID};
    }

    std::vector<CK_OBJECT_HANDLE> AllObjects(const TokenInfo &info, CK_SESSION_HANDLE session)
    {
        std::vector<CK_OBJECT_HANDLE> out;
        for (CK_OBJECT_HANDLE h = kKemPublic; h <= kHssPrivate; ++h)
            if (ObjectExists(h, info) && (!IsPrivateObject(h) || g.logged_in))
                out.push_back(h);
        for (const auto &[h, s] : g.secrets)
            if (s.session == session)
                out.push_back(h);
        return out;
    }

    std::span<const std::uint8_t> AttrBytes(const CK_ATTRIBUTE &a)
    {
        if (!a.pValue && a.ulValueLen)
            throw Rv{CKR_ATTRIBUTE_VALUE_INVALID};
        return {static_cast<const std::uint8_t *>(a.pValue), a.ulValueLen};
    }

    std::optional<CK_ULONG> AttrUlong(const CK_ATTRIBUTE &a)
    {
        if (a.ulValueLen != sizeof(CK_ULONG) || !a.pValue)
            throw Rv{CKR_ATTRIBUTE_VALUE_INVALID};
        CK_ULONG v;
        std::memcpy(&v, a.pValue, sizeof v);
        return v;
    }

    std::optional<bool> AttrBool(const CK_ATTRIBUTE &a)
    {
        if (a.ulValueLen != 1 || !a.pValue)
            throw Rv{CKR_ATTRIBUTE_VALUE_INVALID};
        return *static_cast<const CK_BBOOL *>(a.pValue) != CK_FALSE;
    }

    const CK_ATTRIBUTE *FindAttr(CK_ATTRIBUTE_PTR t, CK_ULONG n, CK_ATTRIBUTE_TYPE type)
    {
        for (CK_ULONG i = 0; i < n; ++i)
            if (t[i].type == type)
                return &t[i];
        return nullptr;
    }

    // A new session object holding a shared secret, shaped by the caller's template.
    CK_OBJECT_HANDLE NewSecret(CK_SESSION_HANDLE session, Bytes value, CK_ATTRIBUTE_PTR t, CK_ULONG n)
    {
        if (n && !t)
            throw Rv{CKR_ARGUMENTS_BAD};
        Secret s;
        s.session = session;
        for (CK_ULONG i = 0; i < n; ++i)
        {
            const CK_ATTRIBUTE &a = t[i];
            switch (a.type)
            {
            case CKA_CLASS:
                if (*AttrUlong(a) != CKO_SECRET_KEY)
                    throw Rv{CKR_TEMPLATE_INCONSISTENT};
                break;
            case CKA_KEY_TYPE:
                if (*AttrUlong(a) != CKK_GENERIC_SECRET)
                    throw Rv{CKR_TEMPLATE_INCONSISTENT};
                break;
            case CKA_TOKEN:
                if (*AttrBool(a))
                    throw Rv{CKR_TEMPLATE_INCONSISTENT}; // secrets stay in this process
                break;
            case CKA_VALUE_LEN:
            {
                const CK_ULONG len = *AttrUlong(a);
                if (len == 0 || len > value.size())
                    throw Rv{CKR_TEMPLATE_INCONSISTENT};
                value.resize(len); // the leading bytes, as with CKD_NULL
                break;
            }
            case CKA_SENSITIVE:
                s.sensitive = *AttrBool(a);
                break;
            case CKA_EXTRACTABLE:
                s.extractable = *AttrBool(a);
                break;
            case CKA_LABEL:
            {
                const auto b = AttrBytes(a);
                s.label.assign(b.begin(), b.end());
                break;
            }
            default:
                break; // usage flags such as CKA_DERIVE or CKA_ENCRYPT are accepted and not enforced
            }
        }
        s.value = std::move(value);
        const CK_OBJECT_HANDLE h = g.next_secret++;
        g.secrets.emplace(h, std::move(s));
        return h;
    }

    void Wipe(Bytes &b)
    {
        volatile std::uint8_t *p = b.data();
        for (std::size_t i = 0; i < b.size(); ++i)
            p[i] = 0;
        b.clear();
    }

    void DropSecretsOf(CK_SESSION_HANDLE session)
    {
        for (auto it = g.secrets.begin(); it != g.secrets.end();)
        {
            if (it->second.session == session)
            {
                Wipe(it->second.value);
                it = g.secrets.erase(it);
            }
            else
                ++it;
        }
    }

    // The card for this process, from the environment (see the top of this file).
    std::unique_ptr<TokenCard> OpenCard()
    {
        const char *cp = std::getenv("PQCTOKEN_SIM_CLASSPATH");
        const char *install = std::getenv("PQCTOKEN_SIM_INSTALL");
        if (!cp || !*cp || !install)
        {
            const char *reader = std::getenv("PQCTOKEN_READER");
            return pqctoken::OpenPcscToken(reader ? reader : "");
        }
        const char *java = std::getenv("PQCTOKEN_JAVA");
        std::vector<pqctoken::SimInstall> installs;
        const std::string all(install);
        for (std::size_t at = 0; at <= all.size();)
        {
            std::size_t end = all.find(',', at);
            if (end == std::string::npos)
                end = all.size();
            const std::string item = all.substr(at, end - at);
            const std::size_t colon = item.find(':');
            const std::string hex = colon == std::string::npos ? "" : item.substr(colon + 1);
            if (colon == std::string::npos || hex.size() % 2 ||
                hex.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos)
                throw TransportError("PQCTOKEN_SIM_INSTALL: expected <applet>:<hex>,...");
            pqctoken::SimInstall i{item.substr(0, colon), {}};
            for (std::size_t k = 0; k < hex.size(); k += 2)
                i.data.push_back(static_cast<std::uint8_t>(std::stoul(hex.substr(k, 2), nullptr, 16)));
            installs.push_back(std::move(i));
            at = end + 1;
        }
        std::unique_ptr<pqctoken::Transport> t;
        try
        {
            t = std::make_unique<pqctoken::SimTransport>(java && *java ? java : "java", cp, installs);
        }
        catch (...)
        {
            for (auto &i : installs)
                Wipe(i.data);
            throw;
        }
        for (auto &i : installs)
            Wipe(i.data);
        return std::make_unique<TokenCard>(std::move(t));
    }

    // ── the function tables ──────────────────────────────────────────────────────

    // A function this module does not have, with the signature the table expects.
    template <typename F>
    struct Unsupported;
    template <typename... A>
    struct Unsupported<CK_RV (*)(A...)>
    {
        static CK_RV Call(A...) { return CKR_FUNCTION_NOT_SUPPORTED; }
    };

    CK_FUNCTION_LIST g_list_2_40;
    CK_FUNCTION_LIST_3_2 g_list_3_2;
    CK_INTERFACE g_interfaces[2];
    std::once_flag g_tables_once;

    void BuildTables();
} // namespace

// ── general ──────────────────────────────────────────────────────────────────────

PQC_EXPORT CK_RV C_Initialize(CK_VOID_PTR pInitArgs)
{
    try
    {
        std::lock_guard<std::mutex> lock(g_lock);
        if (g.initialized)
            return CKR_CRYPTOKI_ALREADY_INITIALIZED;
        if (pInitArgs)
        {
            const auto *args = static_cast<const CK_C_INITIALIZE_ARGS *>(pInitArgs);
            if (args->pReserved)
                return CKR_ARGUMENTS_BAD;
            const bool some = args->CreateMutex || args->DestroyMutex || args->LockMutex || args->UnlockMutex;
            const bool all = args->CreateMutex && args->DestroyMutex && args->LockMutex && args->UnlockMutex;
            if (some && !all)
                return CKR_ARGUMENTS_BAD;
            if (some && !(args->flags & CKF_OS_LOCKING_OK))
                return CKR_CANT_LOCK; // this module locks with the operating system only
        }
        g = State{};
        g.card = OpenCard();
        g.initialized = true;
        return CKR_OK;
    }
    catch (const TransportError &)
    {
        return CKR_DEVICE_ERROR;
    }
    catch (...)
    {
        return CKR_GENERAL_ERROR;
    }
}

PQC_EXPORT CK_RV C_Finalize(CK_VOID_PTR pReserved)
{
    if (pReserved)
        return CKR_ARGUMENTS_BAD;
    std::lock_guard<std::mutex> lock(g_lock);
    if (!g.initialized)
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    for (auto &[h, s] : g.secrets)
        Wipe(s.value);
    g = State{}; // closes the card
    return CKR_OK;
}

PQC_EXPORT CK_RV C_GetInfo(CK_INFO_PTR pInfo)
{
    return Guarded(
        [&]
        {
            if (!pInfo)
                return CKR_ARGUMENTS_BAD;
            std::memset(pInfo, 0, sizeof *pInfo);
            pInfo->cryptokiVersion = {3, 2};
            Pad(pInfo->manufacturerID, 32, "Kesto Systems");
            Pad(pInfo->libraryDescription, 32, "PqcToken PKCS#11 module");
            pInfo->libraryVersion = {0, 1};
            return CKR_OK;
        });
}

PQC_EXPORT CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR ppFunctionList)
{
    if (!ppFunctionList)
        return CKR_ARGUMENTS_BAD;
    std::call_once(g_tables_once, BuildTables);
    *ppFunctionList = &g_list_2_40;
    return CKR_OK;
}

PQC_EXPORT CK_RV C_GetInterfaceList(CK_INTERFACE_PTR pInterfacesList, CK_ULONG_PTR pulCount)
{
    if (!pulCount)
        return CKR_ARGUMENTS_BAD;
    std::call_once(g_tables_once, BuildTables);
    constexpr CK_ULONG n = 2;
    if (!pInterfacesList)
    {
        *pulCount = n;
        return CKR_OK;
    }
    if (*pulCount < n)
    {
        *pulCount = n;
        return CKR_BUFFER_TOO_SMALL;
    }
    std::copy(std::begin(g_interfaces), std::end(g_interfaces), pInterfacesList);
    *pulCount = n;
    return CKR_OK;
}

PQC_EXPORT CK_RV C_GetInterface(CK_UTF8CHAR_PTR pInterfaceName, CK_VERSION_PTR pVersion,
                                CK_INTERFACE_PTR_PTR ppInterface, CK_FLAGS flags)
{
    if (!ppInterface)
        return CKR_ARGUMENTS_BAD;
    std::call_once(g_tables_once, BuildTables);
    if (pInterfaceName && std::string_view(reinterpret_cast<const char *>(pInterfaceName)) != kInterfaceName)
        return CKR_ARGUMENTS_BAD;
    if (flags != 0)
        return CKR_ARGUMENTS_BAD; // no interface here promises anything a flag asks for
    for (CK_INTERFACE &i : g_interfaces)
    {
        const CK_VERSION v = *static_cast<const CK_VERSION *>(i.pFunctionList); // each table starts with it
        if (!pVersion || (pVersion->major == v.major && pVersion->minor == v.minor))
        {
            *ppInterface = &i;
            return CKR_OK;
        }
    }
    return CKR_ARGUMENTS_BAD;
}

// ── slot and token ───────────────────────────────────────────────────────────────

PQC_EXPORT CK_RV C_GetSlotList(CK_BBOOL tokenPresent, CK_SLOT_ID_PTR pSlotList, CK_ULONG_PTR pulCount)
{
    return Guarded(
        [&]
        {
            if (!pulCount)
                return CKR_ARGUMENTS_BAD;
            const CK_ULONG n = (tokenPresent && !g.card) ? 0 : 1;
            if (!pSlotList)
            {
                *pulCount = n;
                return CKR_OK;
            }
            if (*pulCount < n)
            {
                *pulCount = n;
                return CKR_BUFFER_TOO_SMALL;
            }
            if (n)
                pSlotList[0] = kSlot;
            *pulCount = n;
            return CKR_OK;
        });
}

PQC_EXPORT CK_RV C_GetSlotInfo(CK_SLOT_ID slotID, CK_SLOT_INFO_PTR pInfo)
{
    return Guarded(
        [&]
        {
            RequireSlot(slotID);
            if (!pInfo)
                return CKR_ARGUMENTS_BAD;
            std::memset(pInfo, 0, sizeof *pInfo);
            Pad(pInfo->slotDescription, 64, g.card ? g.card->Description() : "PqcToken: no card");
            Pad(pInfo->manufacturerID, 32, "Kesto Systems");
            pInfo->flags = CKF_REMOVABLE_DEVICE | CKF_HW_SLOT | (g.card ? CKF_TOKEN_PRESENT : 0);
            return CKR_OK;
        });
}

PQC_EXPORT CK_RV C_GetTokenInfo(CK_SLOT_ID slotID, CK_TOKEN_INFO_PTR pInfo)
{
    return Guarded(
        [&]
        {
            RequireSlot(slotID);
            if (!pInfo)
                return CKR_ARGUMENTS_BAD;
            Refresh();
            std::memset(pInfo, 0, sizeof *pInfo);
            Pad(pInfo->label, 32, "PqcToken");
            Pad(pInfo->manufacturerID, 32, "Kesto Systems");
            Pad(pInfo->model, 16, "PqcToken 1");
            const std::string serial = g.card ? g.card->Serial() : std::string();
            Pad(pInfo->serialNumber, 16, serial.empty() ? "unknown" : serial);
            pInfo->flags = CKF_LOGIN_REQUIRED | CKF_USER_PIN_INITIALIZED | CKF_TOKEN_INITIALIZED;
            pInfo->ulMaxSessionCount = CK_EFFECTIVELY_INFINITE;
            pInfo->ulSessionCount = g.sessions.size();
            pInfo->ulMaxRwSessionCount = CK_EFFECTIVELY_INFINITE;
            pInfo->ulRwSessionCount = static_cast<CK_ULONG>(
                std::count_if(g.sessions.begin(), g.sessions.end(),
                              [](const auto &s) { return (s.second.flags & CKF_RW_SESSION) != 0; }));
            pInfo->ulMaxPinLen = 32;
            pInfo->ulMinPinLen = 1;
            pInfo->ulTotalPublicMemory = pInfo->ulFreePublicMemory = CK_UNAVAILABLE_INFORMATION;
            pInfo->ulTotalPrivateMemory = pInfo->ulFreePrivateMemory = CK_UNAVAILABLE_INFORMATION;
            pInfo->hardwareVersion = {0, 0};
            pInfo->firmwareVersion = {1, 0};
            return CKR_OK;
        });
}

namespace
{
    struct MechanismEntry
    {
        CK_MECHANISM_TYPE type;
        CK_MECHANISM_INFO info;
    };
    // Key sizes: HSS and ML-KEM give none in bits that mean much; 384 for P-384.
    constexpr MechanismEntry kMechanisms[] = {
        {CKM_HSS_KEY_PAIR_GEN, {0, 0, CKF_HW | CKF_GENERATE_KEY_PAIR}},
        {CKM_HSS, {0, 0, CKF_HW | CKF_SIGN}},
        {CKM_ML_KEM_KEY_PAIR_GEN, {0, 0, CKF_HW | CKF_GENERATE_KEY_PAIR}},
        {CKM_ML_KEM, {0, 0, CKF_HW | CKF_DECAPSULATE}},
        {CKM_EC_KEY_PAIR_GEN, {384, 384, CKF_HW | CKF_GENERATE_KEY_PAIR | CKF_EC_F_P | CKF_EC_OID | CKF_EC_UNCOMPRESS}},
        {CKM_ECDH1_DERIVE, {384, 384, CKF_HW | CKF_DERIVE | CKF_EC_F_P | CKF_EC_OID | CKF_EC_UNCOMPRESS}},
    };

    // Whether the card has the applet behind a mechanism.
    bool Offered(CK_MECHANISM_TYPE type)
    {
        switch (type)
        {
        case CKM_HSS_KEY_PAIR_GEN:
        case CKM_HSS:
            return Card().Has(pqctoken::Applet::Hss);
        case CKM_ML_KEM_KEY_PAIR_GEN:
        case CKM_ML_KEM:
            return Card().Has(pqctoken::Applet::MlKem);
        case CKM_EC_KEY_PAIR_GEN:
        case CKM_ECDH1_DERIVE:
            return Card().Has(pqctoken::Applet::Ec);
        default:
            return false;
        }
    }

    void RequireMechanism(CK_MECHANISM_TYPE type)
    {
        if (!Offered(type))
            throw Rv{CKR_MECHANISM_INVALID};
    }
} // namespace

PQC_EXPORT CK_RV C_GetMechanismList(CK_SLOT_ID slotID, CK_MECHANISM_TYPE_PTR pMechanismList, CK_ULONG_PTR pulCount)
{
    return Guarded(
        [&]
        {
            RequireSlot(slotID);
            Card();
            if (!pulCount)
                return CKR_ARGUMENTS_BAD;
            std::vector<CK_MECHANISM_TYPE> list;
            for (const MechanismEntry &m : kMechanisms)
                if (Offered(m.type))
                    list.push_back(m.type);
            const CK_ULONG n = list.size();
            if (!pMechanismList)
            {
                *pulCount = n;
                return CKR_OK;
            }
            if (*pulCount < n)
            {
                *pulCount = n;
                return CKR_BUFFER_TOO_SMALL;
            }
            for (CK_ULONG i = 0; i < n; ++i)
                pMechanismList[i] = list[i];
            *pulCount = n;
            return CKR_OK;
        });
}

PQC_EXPORT CK_RV C_GetMechanismInfo(CK_SLOT_ID slotID, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR pInfo)
{
    return Guarded(
        [&]
        {
            RequireSlot(slotID);
            Card();
            if (!pInfo)
                return CKR_ARGUMENTS_BAD;
            for (const MechanismEntry &m : kMechanisms)
                if (m.type == type && Offered(type))
                {
                    *pInfo = m.info;
                    return CKR_OK;
                }
            return CKR_MECHANISM_INVALID;
        });
}

// ── sessions and login ───────────────────────────────────────────────────────────

PQC_EXPORT CK_RV C_OpenSession(CK_SLOT_ID slotID, CK_FLAGS flags, CK_VOID_PTR, CK_NOTIFY,
                               CK_SESSION_HANDLE_PTR phSession)
{
    return Guarded(
        [&]
        {
            RequireSlot(slotID);
            Card();
            if (!phSession)
                return CKR_ARGUMENTS_BAD;
            if (!(flags & CKF_SERIAL_SESSION))
                return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
            const CK_SESSION_HANDLE h = g.next_session++;
            g.sessions[h].flags = flags & (CKF_SERIAL_SESSION | CKF_RW_SESSION);
            *phSession = h;
            return CKR_OK;
        });
}

PQC_EXPORT CK_RV C_CloseSession(CK_SESSION_HANDLE hSession)
{
    return Guarded(
        [&]
        {
            RequireSession(hSession);
            DropSecretsOf(hSession);
            g.sessions.erase(hSession);
            if (g.sessions.empty() && g.card && g.logged_in)
            {
                g.card->Logout(); // login state belongs to the application's sessions
                g.logged_in = false;
            }
            return CKR_OK;
        });
}

PQC_EXPORT CK_RV C_CloseAllSessions(CK_SLOT_ID slotID)
{
    return Guarded(
        [&]
        {
            RequireSlot(slotID);
            for (const auto &[h, s] : g.sessions)
                DropSecretsOf(h);
            g.sessions.clear();
            if (g.card && g.logged_in)
            {
                g.card->Logout();
                g.logged_in = false;
            }
            return CKR_OK;
        });
}

PQC_EXPORT CK_RV C_GetSessionInfo(CK_SESSION_HANDLE hSession, CK_SESSION_INFO_PTR pInfo)
{
    return Guarded(
        [&]
        {
            const Session &s = RequireSession(hSession);
            if (!pInfo)
                return CKR_ARGUMENTS_BAD;
            const bool rw = (s.flags & CKF_RW_SESSION) != 0;
            pInfo->slotID = kSlot;
            pInfo->state = g.logged_in ? (rw ? CKS_RW_USER_FUNCTIONS : CKS_RO_USER_FUNCTIONS)
                                       : (rw ? CKS_RW_PUBLIC_SESSION : CKS_RO_PUBLIC_SESSION);
            pInfo->flags = s.flags;
            pInfo->ulDeviceError = 0;
            return CKR_OK;
        });
}

PQC_EXPORT CK_RV C_Login(CK_SESSION_HANDLE hSession, CK_USER_TYPE userType, CK_UTF8CHAR_PTR pPin, CK_ULONG ulPinLen)
{
    return Guarded(
        [&]
        {
            RequireSession(hSession);
            if (userType != CKU_USER)
                return CKR_USER_TYPE_INVALID; // the token has one PIN, the user's
            if (!pPin && ulPinLen)
                return CKR_ARGUMENTS_BAD;
            if (g.logged_in)
                return CKR_USER_ALREADY_LOGGED_IN;
            if (ulPinLen < 1 || ulPinLen > 32)
                return CKR_PIN_LEN_RANGE;
            Card().VerifyPin({pPin, ulPinLen});
            g.logged_in = true;
            return CKR_OK;
        });
}

PQC_EXPORT CK_RV C_Logout(CK_SESSION_HANDLE hSession)
{
    return Guarded(
        [&]
        {
            RequireSession(hSession);
            if (!g.logged_in)
                return CKR_USER_NOT_LOGGED_IN;
            Card().Logout();
            g.logged_in = false;
            return CKR_OK;
        });
}

// ── objects ──────────────────────────────────────────────────────────────────────

PQC_EXPORT CK_RV C_GetAttributeValue(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hObject,
                                     CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount)
{
    return Guarded(
        [&]
        {
            RequireSession(hSession);
            if (!pTemplate && ulCount)
                return CKR_ARGUMENTS_BAD;
            const TokenInfo info = Refresh();
            RequireObject(hObject, info);
            const Attributes attrs = AttributesOf(hObject, info);
            CK_RV rv = CKR_OK;
            for (CK_ULONG i = 0; i < ulCount; ++i)
            {
                CK_ATTRIBUTE &a = pTemplate[i];
                const auto it = attrs.find(a.type);
                if (it == attrs.end())
                {
                    a.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                    rv = CKR_ATTRIBUTE_TYPE_INVALID;
                }
                else if (!it->second)
                {
                    a.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                    rv = CKR_ATTRIBUTE_SENSITIVE;
                }
                else if (!a.pValue)
                    a.ulValueLen = it->second->size();
                else if (a.ulValueLen < it->second->size())
                {
                    a.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                    rv = CKR_BUFFER_TOO_SMALL;
                }
                else
                {
                    std::memcpy(a.pValue, it->second->data(), it->second->size());
                    a.ulValueLen = it->second->size();
                }
            }
            return rv;
        });
}

PQC_EXPORT CK_RV C_FindObjectsInit(CK_SESSION_HANDLE hSession, CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount)
{
    return Guarded(
        [&]
        {
            Session &s = RequireSession(hSession);
            if (!pTemplate && ulCount)
                return CKR_ARGUMENTS_BAD;
            if (s.found)
                return CKR_OPERATION_ACTIVE;
            const TokenInfo info = Refresh();
            std::vector<CK_OBJECT_HANDLE> hits;
            for (const CK_OBJECT_HANDLE h : AllObjects(info, hSession))
            {
                const Attributes attrs = AttributesOf(h, info);
                bool match = true;
                for (CK_ULONG i = 0; i < ulCount && match; ++i)
                {
                    const auto it = attrs.find(pTemplate[i].type);
                    const auto want = AttrBytes(pTemplate[i]);
                    match = it != attrs.end() && it->second &&
                            std::ranges::equal(*it->second, want);
                }
                if (match)
                    hits.push_back(h);
            }
            s.found = std::move(hits);
            s.found_at = 0;
            return CKR_OK;
        });
}

PQC_EXPORT CK_RV C_FindObjects(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE_PTR phObject, CK_ULONG ulMaxObjectCount,
                               CK_ULONG_PTR pulObjectCount)
{
    return Guarded(
        [&]
        {
            Session &s = RequireSession(hSession);
            if (!phObject || !pulObjectCount)
                return CKR_ARGUMENTS_BAD;
            if (!s.found)
                return CKR_OPERATION_NOT_INITIALIZED;
            CK_ULONG n = 0;
            while (n < ulMaxObjectCount && s.found_at < s.found->size())
                phObject[n++] = (*s.found)[s.found_at++];
            *pulObjectCount = n;
            return CKR_OK;
        });
}

PQC_EXPORT CK_RV C_FindObjectsFinal(CK_SESSION_HANDLE hSession)
{
    return Guarded(
        [&]
        {
            Session &s = RequireSession(hSession);
            if (!s.found)
                return CKR_OPERATION_NOT_INITIALIZED;
            s.found.reset();
            return CKR_OK;
        });
}

PQC_EXPORT CK_RV C_DestroyObject(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hObject)
{
    return Guarded(
        [&]
        {
            RequireSession(hSession);
            const auto it = g.secrets.find(hObject);
            if (it == g.secrets.end())
                return hObject >= kKemPublic && hObject <= kHssPrivate ? CKR_ACTION_PROHIBITED
                                                                      : CKR_OBJECT_HANDLE_INVALID;
            Wipe(it->second.value);
            g.secrets.erase(it);
            return CKR_OK;
        });
}

// ── key generation ───────────────────────────────────────────────────────────────

PQC_EXPORT CK_RV C_GenerateKeyPair(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                                   CK_ATTRIBUTE_PTR pPublicKeyTemplate, CK_ULONG ulPublicKeyAttributeCount,
                                   CK_ATTRIBUTE_PTR pPrivateKeyTemplate, CK_ULONG ulPrivateKeyAttributeCount,
                                   CK_OBJECT_HANDLE_PTR phPublicKey, CK_OBJECT_HANDLE_PTR phPrivateKey)
{
    return Guarded(
        [&]
        {
            RequireSession(hSession);
            if (!pMechanism || !phPublicKey || !phPrivateKey ||
                (!pPublicKeyTemplate && ulPublicKeyAttributeCount) ||
                (!pPrivateKeyTemplate && ulPrivateKeyAttributeCount))
                return CKR_ARGUMENTS_BAD;
            if (!g.logged_in)
                return CKR_USER_NOT_LOGGED_IN;
            const TokenInfo info = Refresh();
            // The card makes keys of one shape; a template may only confirm it.
            auto check = [&](CK_ATTRIBUTE_TYPE type, CK_ULONG want)
            {
                for (const auto &[t, n] : {std::pair{pPublicKeyTemplate, ulPublicKeyAttributeCount},
                                           std::pair{pPrivateKeyTemplate, ulPrivateKeyAttributeCount}})
                    if (const CK_ATTRIBUTE *a = FindAttr(t, n, type); a && *AttrUlong(*a) != want)
                        throw Rv{CKR_TEMPLATE_INCONSISTENT};
            };
            RequireMechanism(pMechanism->mechanism);
            switch (pMechanism->mechanism)
            {
            case CKM_HSS_KEY_PAIR_GEN:
                check(CKA_HSS_LEVELS, 1);
                check(CKA_HSS_LMS_TYPE, info.lms_height == 10 ? 6 : 5);
                check(CKA_HSS_LMOTS_TYPE, info.winternitz == 8 ? 4 : 3);
                Card().GenerateHss();
                *phPublicKey = kHssPublic;
                *phPrivateKey = kHssPrivate;
                break;
            case CKM_ML_KEM_KEY_PAIR_GEN:
                check(CKA_PARAMETER_SET, CKP_ML_KEM_1024);
                Card().GenerateMlKem();
                *phPublicKey = kKemPublic;
                *phPrivateKey = kKemPrivate;
                break;
            case CKM_EC_KEY_PAIR_GEN:
            {
                const CK_ATTRIBUTE *params =
                    FindAttr(pPublicKeyTemplate, ulPublicKeyAttributeCount, CKA_EC_PARAMS);
                if (!params)
                    return CKR_TEMPLATE_INCOMPLETE;
                if (!std::ranges::equal(AttrBytes(*params), kP384Oid))
                    return CKR_TEMPLATE_INCONSISTENT; // P-384 only
                Card().GenerateEc();
                *phPublicKey = kEcPublic;
                *phPrivateKey = kEcPrivate;
                break;
            }
            default:
                return CKR_MECHANISM_INVALID;
            }
            Refresh();
            return CKR_OK;
        });
}

// ── signing (HSS) ────────────────────────────────────────────────────────────────

PQC_EXPORT CK_RV C_SignInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey)
{
    return Guarded(
        [&]
        {
            Session &s = RequireSession(hSession);
            if (!pMechanism)
                return CKR_ARGUMENTS_BAD;
            if (s.signing)
                return CKR_OPERATION_ACTIVE;
            if (pMechanism->mechanism != CKM_HSS)
                return CKR_MECHANISM_INVALID;
            RequireMechanism(pMechanism->mechanism);
            if (pMechanism->pParameter || pMechanism->ulParameterLen)
                return CKR_MECHANISM_PARAM_INVALID;
            const TokenInfo info = Refresh();
            RequireObject(hKey, info);
            if (hKey != kHssPrivate)
                return CKR_KEY_TYPE_INCONSISTENT;
            s.signing = true;
            s.to_sign.clear();
            return CKR_OK;
        });
}

namespace
{
    // Ends the operation, unless the caller only asked for the length (or gave too
    // small a buffer), as PKCS#11 section 5.2 wants.
    CK_RV FinishSign(Session &s, CK_BYTE_PTR pSignature, CK_ULONG_PTR pulSignatureLen)
    {
        if (!pulSignatureLen)
        {
            s.signing = false;
            return CKR_ARGUMENTS_BAD;
        }
        const std::size_t len = pqctoken::HssSignatureSize(Card().Info());
        if (!pSignature)
        {
            *pulSignatureLen = len;
            return CKR_OK;
        }
        if (*pulSignatureLen < len)
        {
            *pulSignatureLen = len;
            return CKR_BUFFER_TOO_SMALL;
        }
        s.signing = false;
        const Bytes sig = Card().HssSign(s.to_sign);
        s.to_sign.clear();
        if (sig.size() != len)
            throw TransportError("card: a signature of an unexpected length");
        std::memcpy(pSignature, sig.data(), sig.size());
        *pulSignatureLen = sig.size();
        return CKR_OK;
    }
} // namespace

PQC_EXPORT CK_RV C_Sign(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData, CK_ULONG ulDataLen, CK_BYTE_PTR pSignature,
                        CK_ULONG_PTR pulSignatureLen)
{
    return Guarded(
        [&]
        {
            Session &s = RequireSession(hSession);
            if (!s.signing)
                return CKR_OPERATION_NOT_INITIALIZED;
            if (!pData && ulDataLen)
            {
                s.signing = false;
                return CKR_ARGUMENTS_BAD;
            }
            if (ulDataLen > pqctoken::kMaxMessage)
            {
                s.signing = false;
                return CKR_DATA_LEN_RANGE;
            }
            s.to_sign.assign(pData, pData + ulDataLen);
            try
            {
                return FinishSign(s, pSignature, pulSignatureLen);
            }
            catch (...)
            {
                s.signing = false;
                throw;
            }
        });
}

PQC_EXPORT CK_RV C_SignUpdate(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pPart, CK_ULONG ulPartLen)
{
    return Guarded(
        [&]
        {
            Session &s = RequireSession(hSession);
            if (!s.signing)
                return CKR_OPERATION_NOT_INITIALIZED;
            if ((!pPart && ulPartLen) || s.to_sign.size() + ulPartLen > pqctoken::kMaxMessage)
            {
                s.signing = false;
                return !pPart && ulPartLen ? CKR_ARGUMENTS_BAD : CKR_DATA_LEN_RANGE;
            }
            s.to_sign.insert(s.to_sign.end(), pPart, pPart + ulPartLen);
            return CKR_OK;
        });
}

PQC_EXPORT CK_RV C_SignFinal(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pSignature, CK_ULONG_PTR pulSignatureLen)
{
    return Guarded(
        [&]
        {
            Session &s = RequireSession(hSession);
            if (!s.signing)
                return CKR_OPERATION_NOT_INITIALIZED;
            try
            {
                return FinishSign(s, pSignature, pulSignatureLen);
            }
            catch (...)
            {
                s.signing = false;
                throw;
            }
        });
}

// ── key agreement (P-384) and decapsulation (ML-KEM) ─────────────────────────────

PQC_EXPORT CK_RV C_DeriveKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hBaseKey,
                             CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulAttributeCount, CK_OBJECT_HANDLE_PTR phKey)
{
    return Guarded(
        [&]
        {
            RequireSession(hSession);
            if (!pMechanism || !phKey)
                return CKR_ARGUMENTS_BAD;
            if (pMechanism->mechanism != CKM_ECDH1_DERIVE)
                return CKR_MECHANISM_INVALID;
            RequireMechanism(pMechanism->mechanism);
            if (!pMechanism->pParameter || pMechanism->ulParameterLen != sizeof(CK_ECDH1_DERIVE_PARAMS))
                return CKR_MECHANISM_PARAM_INVALID;
            const auto *p = static_cast<const CK_ECDH1_DERIVE_PARAMS *>(pMechanism->pParameter);
            if (p->kdf != CKD_NULL || p->ulSharedDataLen != 0 || !p->pPublicData)
                return CKR_MECHANISM_PARAM_INVALID; // the raw X coordinate only
            std::span<const std::uint8_t> point(p->pPublicData, p->ulPublicDataLen);
            // The point as it is, or inside a DER OCTET STRING.
            if (point.size() == pqctoken::kEcPointSize + 2 && point[0] == 0x04 &&
                point[1] == pqctoken::kEcPointSize)
                point = point.subspan(2);
            if (point.size() != pqctoken::kEcPointSize || point[0] != 0x04)
                return CKR_MECHANISM_PARAM_INVALID;
            const TokenInfo info = Refresh();
            RequireObject(hBaseKey, info);
            if (hBaseKey != kEcPrivate)
                return CKR_KEY_TYPE_INCONSISTENT;
            Bytes secret;
            try
            {
                secret = Card().EcAgree(point);
            }
            catch (const CardRefused &e)
            {
                return e.sw() == 0x6a80 ? CKR_MECHANISM_PARAM_INVALID : FromCard(e); // not a point on the curve
            }
            *phKey = NewSecret(hSession, std::move(secret), pTemplate, ulAttributeCount);
            return CKR_OK;
        });
}

PQC_EXPORT CK_RV C_DecapsulateKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
                                  CK_OBJECT_HANDLE hPrivateKey, CK_ATTRIBUTE_PTR pTemplate,
                                  CK_ULONG ulAttributeCount, CK_BYTE_PTR pCiphertext, CK_ULONG ulCiphertextLen,
                                  CK_OBJECT_HANDLE_PTR phKey)
{
    return Guarded(
        [&]
        {
            RequireSession(hSession);
            if (!pMechanism || !phKey || !pCiphertext)
                return CKR_ARGUMENTS_BAD;
            if (pMechanism->mechanism != CKM_ML_KEM)
                return CKR_MECHANISM_INVALID;
            RequireMechanism(pMechanism->mechanism);
            if (pMechanism->pParameter || pMechanism->ulParameterLen)
                return CKR_MECHANISM_PARAM_INVALID;
            if (ulCiphertextLen != pqctoken::kMlKemCiphertextSize)
                return CKR_ENCRYPTED_DATA_LEN_RANGE;
            const TokenInfo info = Refresh();
            RequireObject(hPrivateKey, info);
            if (hPrivateKey != kKemPrivate)
                return CKR_KEY_TYPE_INCONSISTENT;
            Bytes secret = Card().MlKemDecapsulate({pCiphertext, ulCiphertextLen});
            *phKey = NewSecret(hSession, std::move(secret), pTemplate, ulAttributeCount);
            return CKR_OK;
        });
}

// ── the tables ───────────────────────────────────────────────────────────────────

namespace
{
    void BuildTables()
    {
#define PQC_STUB(name, args) list.name = Unsupported<CK_##name>::Call;
#define PQC_FILL(list_ref)                                                                                            \
    do                                                                                                                \
    {                                                                                                                 \
        auto &list = list_ref;                                                                                        \
        PQC_P11_FUNCTIONS_2_40(PQC_STUB)                                                                              \
        list.C_Initialize = C_Initialize;                                                                             \
        list.C_Finalize = C_Finalize;                                                                                 \
        list.C_GetInfo = C_GetInfo;                                                                                   \
        list.C_GetFunctionList = C_GetFunctionList;                                                                   \
        list.C_GetSlotList = C_GetSlotList;                                                                           \
        list.C_GetSlotInfo = C_GetSlotInfo;                                                                           \
        list.C_GetTokenInfo = C_GetTokenInfo;                                                                         \
        list.C_GetMechanismList = C_GetMechanismList;                                                                 \
        list.C_GetMechanismInfo = C_GetMechanismInfo;                                                                 \
        list.C_OpenSession = C_OpenSession;                                                                           \
        list.C_CloseSession = C_CloseSession;                                                                         \
        list.C_CloseAllSessions = C_CloseAllSessions;                                                                 \
        list.C_GetSessionInfo = C_GetSessionInfo;                                                                     \
        list.C_Login = C_Login;                                                                                       \
        list.C_Logout = C_Logout;                                                                                     \
        list.C_DestroyObject = C_DestroyObject;                                                                       \
        list.C_GetAttributeValue = C_GetAttributeValue;                                                               \
        list.C_FindObjectsInit = C_FindObjectsInit;                                                                   \
        list.C_FindObjects = C_FindObjects;                                                                           \
        list.C_FindObjectsFinal = C_FindObjectsFinal;                                                                 \
        list.C_SignInit = C_SignInit;                                                                                 \
        list.C_Sign = C_Sign;                                                                                         \
        list.C_SignUpdate = C_SignUpdate;                                                                             \
        list.C_SignFinal = C_SignFinal;                                                                               \
        list.C_GenerateKeyPair = C_GenerateKeyPair;                                                                   \
        list.C_DeriveKey = C_DeriveKey;                                                                               \
    } while (0)
        PQC_FILL(g_list_2_40);
        g_list_2_40.version = {2, 40};
        {
            auto &list = g_list_3_2;
            PQC_P11_FUNCTIONS_3_0(PQC_STUB)
            PQC_P11_FUNCTIONS_3_2(PQC_STUB)
        }
        PQC_FILL(g_list_3_2);
        g_list_3_2.version = {3, 2};
        g_list_3_2.C_GetInterfaceList = C_GetInterfaceList;
        g_list_3_2.C_GetInterface = C_GetInterface;
        g_list_3_2.C_DecapsulateKey = C_DecapsulateKey;
#undef PQC_FILL
#undef PQC_STUB
        static CK_UTF8CHAR name[] = "PKCS 11";
        g_interfaces[0] = CK_INTERFACE{name, &g_list_3_2, 0};
        g_interfaces[1] = CK_INTERFACE{name, &g_list_2_40, 0};
    }
} // namespace
