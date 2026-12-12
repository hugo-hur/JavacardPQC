// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

// pcsc.cpp - a card in a PC/SC reader, through pcsc-lite.
//
// libpcsclite.so.1 is loaded when a token is first looked for, as OpenSC does,
// so the module builds without pcsc-lite's headers and loads where pcsc-lite
// is missing (it then has no token). The declarations below are pcsc-lite's
// on Linux, where DWORD is unsigned long and LONG is long; Windows and macOS
// have their own and are not handled here.
//
// The card is shared with other programs. Each of TokenCard's operations runs
// in one PC/SC transaction, so no other program's commands come between its
// commands; between operations another program may select another applet, so
// the token selects its own again. A card another program reset or switched
// off is reconnected (with a reset, to power it); its PIN is then no longer
// verified, which the module sees in the card's next INFO.

#include "token_card.hpp"

#include <dlfcn.h>

#include <cstdint>
#include <cstdio>
#include <memory>
#include <string>
#include <vector>

namespace pqctoken
{
    namespace
    {
        using LONG = long;
        using DWORD = unsigned long;
        using SCARDCONTEXT = LONG;
        using SCARDHANDLE = LONG;
        struct SCARD_IO_REQUEST
        {
            unsigned long dwProtocol;
            unsigned long cbPciLength;
        };

        constexpr DWORD kScopeSystem = 2;
        constexpr DWORD kShareShared = 2;
        constexpr DWORD kProtocolT0 = 1, kProtocolT1 = 2;
        constexpr DWORD kLeaveCard = 0, kResetOnReconnect = 1; // SCARD_LEAVE_CARD, SCARD_RESET_CARD
        constexpr std::uint32_t kSuccess = 0;
        constexpr std::uint32_t kResetCard = 0x80100068;      // SCARD_W_RESET_CARD
        constexpr std::uint32_t kRemovedCard = 0x80100069;    // SCARD_W_REMOVED_CARD
        constexpr std::uint32_t kNoSmartcard = 0x8010000C;    // SCARD_E_NO_SMARTCARD
        constexpr std::uint32_t kInsufficientBuffer = 0x80100008;

        // The functions used, from libpcsclite.so.1, loaded once and never unloaded.
        struct Pcsc
        {
            LONG (*EstablishContext)(DWORD, const void *, const void *, SCARDCONTEXT *);
            LONG (*ReleaseContext)(SCARDCONTEXT);
            LONG (*ListReaders)(SCARDCONTEXT, const char *, char *, DWORD *);
            LONG (*Connect)(SCARDCONTEXT, const char *, DWORD, DWORD, SCARDHANDLE *, DWORD *);
            LONG (*Reconnect)(SCARDHANDLE, DWORD, DWORD, DWORD, DWORD *);
            LONG (*Disconnect)(SCARDHANDLE, DWORD);
            LONG (*BeginTransaction)(SCARDHANDLE);
            LONG (*EndTransaction)(SCARDHANDLE, DWORD);
            LONG (*Transmit)(SCARDHANDLE, const SCARD_IO_REQUEST *, const unsigned char *, DWORD,
                             SCARD_IO_REQUEST *, unsigned char *, DWORD *);
        };

        template <typename F>
        bool Bind(void *lib, const char *name, F &f)
        {
            f = reinterpret_cast<F>(::dlsym(lib, name));
            return f != nullptr;
        }

        // Null if pcsc-lite is not installed.
        const Pcsc *Library()
        {
            static const Pcsc *loaded = []() -> const Pcsc *
            {
                void *lib = ::dlopen("libpcsclite.so.1", RTLD_NOW | RTLD_LOCAL);
                if (!lib)
                    return nullptr;
                static Pcsc p;
                if (!Bind(lib, "SCardEstablishContext", p.EstablishContext) ||
                    !Bind(lib, "SCardReleaseContext", p.ReleaseContext) ||
                    !Bind(lib, "SCardListReaders", p.ListReaders) || !Bind(lib, "SCardConnect", p.Connect) ||
                    !Bind(lib, "SCardReconnect", p.Reconnect) || !Bind(lib, "SCardDisconnect", p.Disconnect) ||
                    !Bind(lib, "SCardBeginTransaction", p.BeginTransaction) ||
                    !Bind(lib, "SCardEndTransaction", p.EndTransaction) || !Bind(lib, "SCardTransmit", p.Transmit))
                    return nullptr;
                return &p;
            }();
            return loaded;
        }

        std::uint32_t Code(LONG rv) { return static_cast<std::uint32_t>(rv); }

        std::string Failure(const char *what, LONG rv)
        {
            char hex[16];
            std::snprintf(hex, sizeof hex, "%08X", Code(rv));
            return std::string("PC/SC: ") + what + " failed (" + hex + ")";
        }

        // One PC/SC context, shared by the transport that uses it.
        class Context
        {
        public:
            explicit Context(const Pcsc &p) : p_(p)
            {
                const LONG rv = p_.EstablishContext(kScopeSystem, nullptr, nullptr, &ctx_);
                if (Code(rv) != kSuccess)
                    throw TransportError(Failure("SCardEstablishContext", rv));
            }
            ~Context() { p_.ReleaseContext(ctx_); }
            Context(const Context &) = delete;
            Context &operator=(const Context &) = delete;
            SCARDCONTEXT get() const { return ctx_; }

        private:
            const Pcsc &p_;
            SCARDCONTEXT ctx_ = 0;
        };

        class PcscTransport final : public Transport
        {
        public:
            PcscTransport(const Pcsc &p, std::shared_ptr<Context> ctx, std::string reader, SCARDHANDLE card,
                          DWORD protocol)
                : p_(p), ctx_(std::move(ctx)), reader_(std::move(reader)), card_(card), protocol_(protocol)
            {
            }
            ~PcscTransport() override
            {
                if (in_transaction_)
                    p_.EndTransaction(card_, kLeaveCard);
                p_.Disconnect(card_, kLeaveCard);
            }
            PcscTransport(const PcscTransport &) = delete;
            PcscTransport &operator=(const PcscTransport &) = delete;

            bool Begin() override
            {
                LONG rv = p_.BeginTransaction(card_);
                if (Code(rv) == kResetCard)
                {
                    // Another program reset the card, or switched it off on leaving
                    // (pyscard does by default): connect again with a reset, which
                    // powers it up, and go on. Its state is gone either way.
                    rv = p_.Reconnect(card_, kShareShared, kProtocolT0 | kProtocolT1, kResetOnReconnect,
                                      &protocol_);
                    if (Code(rv) == kSuccess)
                        rv = p_.BeginTransaction(card_);
                }
                Check("SCardBeginTransaction", rv);
                in_transaction_ = true;
                return true; // between transactions, anyone may have used the card
            }

            void End() noexcept override
            {
                if (in_transaction_)
                    p_.EndTransaction(card_, kLeaveCard);
                in_transaction_ = false;
            }

            Bytes Transmit(std::span<const std::uint8_t> apdu) override
            {
                const SCARD_IO_REQUEST pci{protocol_, sizeof(SCARD_IO_REQUEST)};
                Bytes answer(258); // a short APDU's answer: up to 256 bytes and the status word
                DWORD n = answer.size();
                const LONG rv =
                    p_.Transmit(card_, &pci, apdu.data(), static_cast<DWORD>(apdu.size()), nullptr, answer.data(), &n);
                Check("SCardTransmit", rv);
                answer.resize(n);
                return answer;
            }

            std::string Description() const override { return reader_; }
            std::string Serial() const override { return serial_; }

            // The IC serial number from the card's CPLC data (GlobalPlatform GET
            // DATA 9F7F, asked of the card manager, which any program may ask);
            // empty if the card does not give it.
            void ReadSerial()
            {
                try
                {
                    Begin();
                    const std::uint8_t select_manager[] = {0x00, 0xA4, 0x04, 0x00, 0x00};
                    const std::uint8_t get_cplc[] = {0x80, 0xCA, 0x9F, 0x7F, 0x00};
                    Bytes a = Transmit(select_manager);
                    if (a.size() >= 2 && a[a.size() - 2] == 0x90 && a[a.size() - 1] == 0x00)
                    {
                        a = Transmit(get_cplc);
                        // 9F 7F 2A, then IC fabricator, type, OS ID, OS date, OS level,
                        // fabrication date (2 bytes each), IC serial number (4 bytes).
                        if (a.size() >= 3 + 16 + 2 && a[0] == 0x9F && a[1] == 0x7F && a[2] >= 16 &&
                            a[a.size() - 2] == 0x90 && a[a.size() - 1] == 0x00)
                        {
                            static const char digits[] = "0123456789ABCDEF";
                            for (int i = 15; i < 19; ++i)
                            {
                                serial_.push_back(digits[a[i] >> 4]);
                                serial_.push_back(digits[a[i] & 15]);
                            }
                        }
                    }
                }
                catch (const TransportError &)
                {
                }
                End();
            }

        private:
            void Check(const char *what, LONG rv)
            {
                if (Code(rv) == kSuccess)
                    return;
                if (Code(rv) == kRemovedCard || Code(rv) == kNoSmartcard)
                    throw TransportError("PC/SC: the card was taken out of " + reader_);
                throw TransportError(Failure(what, rv));
            }

            const Pcsc &p_;
            std::shared_ptr<Context> ctx_; // outlives the connection
            std::string reader_;
            SCARDHANDLE card_;
            DWORD protocol_;
            bool in_transaction_ = false;
            std::string serial_;
        };

        std::vector<std::string> Readers(const Pcsc &p, const Context &ctx)
        {
            for (int attempt = 0; attempt < 3; ++attempt) // a reader may come between the two calls
            {
                DWORD n = 0;
                LONG rv = p.ListReaders(ctx.get(), nullptr, nullptr, &n);
                if (Code(rv) != kSuccess || n == 0)
                    return {}; // no readers (SCARD_E_NO_READERS_AVAILABLE) or no service
                std::vector<char> buf(n);
                rv = p.ListReaders(ctx.get(), nullptr, buf.data(), &n);
                if (Code(rv) == kInsufficientBuffer)
                    continue;
                if (Code(rv) != kSuccess)
                    return {};
                std::vector<std::string> out;
                for (std::size_t at = 0; at < buf.size() && buf[at];)
                {
                    const std::string name(&buf[at]);
                    out.push_back(name);
                    at += name.size() + 1;
                }
                return out;
            }
            return {};
        }
    } // namespace

    std::unique_ptr<TokenCard> OpenPcscToken(const std::string &reader)
    {
        const Pcsc *p = Library();
        if (!p)
            return nullptr;
        std::shared_ptr<Context> ctx;
        try
        {
            ctx = std::make_shared<Context>(*p);
        }
        catch (const TransportError &)
        {
            return nullptr; // no PC/SC service running
        }
        for (const std::string &name : Readers(*p, *ctx))
        {
            if (!reader.empty() && name.find(reader) == std::string::npos)
                continue;
            SCARDHANDLE card = 0;
            DWORD protocol = 0;
            if (Code(p->Connect(ctx->get(), name.c_str(), kShareShared, kProtocolT0 | kProtocolT1, &card,
                                &protocol)) != kSuccess)
                continue; // no card in this reader, or one that cannot be used
            try
            {
                auto transport = std::make_unique<PcscTransport>(*p, ctx, name, card, protocol);
                transport->ReadSerial();
                return std::make_unique<TokenCard>(std::move(transport));
            }
            catch (const TransportError &)
            {
                // A card without a token applet; the transport has disconnected it.
            }
        }
        return nullptr;
    }

} // namespace pqctoken
