// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

#include "token_card.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

namespace pqctoken
{
    namespace
    {
        enum : std::uint8_t
        {
            kInsInfo = 0x10,
            kInsVerifyPin = 0x20,
            kInsLogout = 0x22,
            kInsWrite = 0x26,
            kInsHssGenerateStep = 0x30,
            kInsHssPublicKey = 0x32,
            kInsHssSign = 0x34,
            kInsMlKemGenerate = 0x40,
            kInsMlKemPublicKey = 0x42,
            kInsMlKemDecapsulate = 0x44,
            kInsEcGenerate = 0x50,
            kInsEcPublicKey = 0x52,
            kInsEcdh = 0x54,
            kInsRead = 0xB0,
        };
        constexpr std::size_t kPiece = 200;
        // Bytes asked for per READ: 30 data bytes and the status word fill one
        // T=1 block of 32, the size a card uses until the reader raises its IFSD.
        // Some readers never do (the ACR39U with libccid), and then every further
        // block of an answer costs a character waiting time, about 54 ms on a
        // J3R180: a 2.5 KB signature reads in 0.5 s this way instead of 4 s.
        constexpr std::uint8_t kReadPiece = 30;

        std::string Hex(std::span<const std::uint8_t> b)
        {
            static const char digits[] = "0123456789abcdef";
            std::string s;
            s.reserve(2 * b.size());
            for (const std::uint8_t x : b)
            {
                s.push_back(digits[x >> 4]);
                s.push_back(digits[x & 15]);
            }
            return s;
        }

        std::uint16_t U16(std::span<const std::uint8_t> b, std::size_t at)
        {
            return static_cast<std::uint16_t>((b[at] << 8) | b[at + 1]);
        }
    } // namespace

    CardRefused::CardRefused(std::uint16_t sw)
        : std::runtime_error([sw]
                             {
                                 char text[40];
                                 std::snprintf(text, sizeof text, "card refused: status %04X", sw);
                                 return std::string(text);
                             }()),
          sw_(sw)
    {
    }

    // ── the simulator in a child process ─────────────────────────────────────────

    SimTransport::SimTransport(const std::string &java, const std::string &classpath,
                               std::span<const SimInstall> installs)
    {
        // One socket pair for both directions; MSG_NOSIGNAL keeps a dead
        // simulator from raising SIGPIPE in the application that loaded us.
        int sv[2];
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0)
            throw TransportError("simulator: socketpair failed");
        pid_ = ::fork();
        if (pid_ < 0)
        {
            ::close(sv[0]);
            ::close(sv[1]);
            throw TransportError("simulator: fork failed");
        }
        if (pid_ == 0)
        {
            ::dup2(sv[1], 0);
            ::dup2(sv[1], 1);
            ::execlp(java.c_str(), java.c_str(), "-XX:TieredStopAtLevel=1", "-cp", classpath.c_str(), "TokenSimHost",
                     static_cast<char *>(nullptr));
            ::_exit(127);
        }
        ::close(sv[1]);
        fd_ = sv[0];
        for (const SimInstall &i : installs)
        {
            const std::string answer = Line("install " + i.applet + " " + Hex(i.data));
            if (answer != "ok")
                throw TransportError("simulator: install of " + i.applet + " refused (" + answer + ")");
        }
    }

    SimTransport::~SimTransport()
    {
        if (fd_ >= 0)
            ::close(fd_); // the host ends at the end of its input
        if (pid_ > 0)
            while (::waitpid(pid_, nullptr, 0) < 0 && errno == EINTR)
            {
            }
    }

    std::string SimTransport::Line(const std::string &out)
    {
        const std::string line = out + "\n";
        for (std::size_t done = 0; done < line.size();)
        {
            const ssize_t n = ::send(fd_, line.data() + done, line.size() - done, MSG_NOSIGNAL);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                throw TransportError("simulator: it is not running");
            done += static_cast<std::size_t>(n);
        }
        for (;;)
        {
            const std::size_t nl = pending_.find('\n');
            if (nl != std::string::npos)
            {
                std::string in = pending_.substr(0, nl);
                pending_.erase(0, nl + 1);
                return in;
            }
            char buf[4096];
            const ssize_t n = ::recv(fd_, buf, sizeof buf, 0);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                throw TransportError("simulator: it stopped");
            pending_.append(buf, static_cast<std::size_t>(n));
        }
    }

    Bytes SimTransport::Transmit(std::span<const std::uint8_t> apdu)
    {
        const std::string answer = Line(Hex(apdu));
        if (answer.rfind("error", 0) == 0 || answer.size() % 2 != 0 || answer.size() < 4)
            throw TransportError("simulator: " + answer);
        Bytes out(answer.size() / 2);
        for (std::size_t i = 0; i < out.size(); ++i)
            out[i] = static_cast<std::uint8_t>(std::stoul(answer.substr(2 * i, 2), nullptr, 16));
        // A command with Le and no data (case 2) must not get more than Le bytes.
        if (apdu.size() == 5 && apdu[4] != 0 && out.size() - 2 > apdu[4])
            throw TransportError("simulator: answer longer than Le");
        return out;
    }

    // ── the token's commands ─────────────────────────────────────────────────────

    std::size_t HssSignatureSize(const TokenInfo &info)
    {
        // u32(Nspk = 0) || u32(q) || u32(LM-OTS type) || C || y[p] || u32(LMS type) || path[h]
        const std::size_t p = info.winternitz == 8 ? 34 : 67;
        return 4 + 4 + 4 + 32 * (p + 1) + 4 + 32 * static_cast<std::size_t>(info.lms_height);
    }

    namespace
    {
        // Placeholder AIDs from the private range: F0, a name, then 01. In the
        // order of enum class Applet.
        const Bytes kAids[3] = {
            {0xF0, 'M', 'L', 'K', 'E', 'M', 'T', 'O', 'K', 0x01}, // MlKemToken
            {0xF0, 'E', 'C', 'T', 'O', 'K', 'E', 'N', 0x01},      // EcToken
            {0xF0, 'H', 'S', 'S', 'T', 'O', 'K', 'E', 'N', 0x01}, // HssToken
        };
    } // namespace

    TokenCard::TokenCard(std::unique_ptr<Transport> transport) : transport_(std::move(transport))
    {
        if (!transport_)
            throw TransportError("a token needs a transport");
        const Operation op(*this);
        for (int a = 0; a < 3; ++a)
        {
            Bytes apdu{0x00, 0xA4, 0x04, 0x00, static_cast<std::uint8_t>(kAids[a].size())};
            apdu.insert(apdu.end(), kAids[a].begin(), kAids[a].end());
            const Bytes answer = transport_->Transmit(apdu);
            if (answer.size() < 2)
                throw TransportError("card: answer without a status word");
            if (U16(answer, answer.size() - 2) == 0x9000)
            {
                present_[a] = true;
                selected_ = a;
            }
            else
            {
                // Not there. A card says 6A82, jCardSim 6999; but a SELECT for an
                // applet a card does not have goes to the applet selected before,
                // which may answer anything. That one stays selected, so we no
                // longer know which it is.
                selected_ = -1;
            }
        }
        if (!present_[0] && !present_[1] && !present_[2])
            throw TransportError("card: no token applet");
    }

    TokenCard::Operation::Operation(TokenCard &card) : card_(card)
    {
        if (card_.depth_++ == 0)
        {
            try
            {
                if (card_.transport_->Begin())
                    card_.selected_ = -1;
            }
            catch (...)
            {
                --card_.depth_;
                throw;
            }
        }
    }

    TokenCard::Operation::~Operation()
    {
        if (--card_.depth_ == 0)
            card_.transport_->End();
    }

    bool TokenCard::Has(Applet a) const { return present_[static_cast<int>(a)]; }

    Applet TokenCard::AnyApplet() const
    {
        if (selected_ >= 0)
            return static_cast<Applet>(selected_);
        for (int a = 0; a < 3; ++a)
            if (present_[a])
                return static_cast<Applet>(a);
        throw TransportError("card: no token applet");
    }

    void TokenCard::Select(Applet a)
    {
        const int i = static_cast<int>(a);
        if (!present_[i])
            throw CardRefused(0x6A82); // the card has no such applet
        if (selected_ == i)
            return;
        Bytes apdu{0x00, 0xA4, 0x04, 0x00, static_cast<std::uint8_t>(kAids[i].size())};
        apdu.insert(apdu.end(), kAids[i].begin(), kAids[i].end());
        selected_ = -1;
        const Bytes answer = transport_->Transmit(apdu);
        if (answer.size() < 2 || U16(answer, answer.size() - 2) != 0x9000)
            throw TransportError("card: an applet it had cannot be selected");
        selected_ = i;
    }

    Bytes TokenCard::Command(Applet a, std::uint8_t ins, std::uint16_t p1p2, std::span<const std::uint8_t> data,
                             bool want_answer, std::uint8_t le)
    {
        Select(a);
        if (data.size() > 255)
            throw std::logic_error("command data longer than one short APDU");
        Bytes apdu{0x80, ins, static_cast<std::uint8_t>(p1p2 >> 8), static_cast<std::uint8_t>(p1p2 & 0xff)};
        if (!data.empty())
        {
            apdu.push_back(static_cast<std::uint8_t>(data.size()));
            apdu.insert(apdu.end(), data.begin(), data.end());
        }
        if (want_answer)
            apdu.push_back(le);
        Bytes answer = transport_->Transmit(apdu);
        if (answer.size() < 2)
            throw TransportError("card: answer without a status word");
        const std::uint16_t sw = U16(answer, answer.size() - 2);
        answer.resize(answer.size() - 2);
        if (sw != 0x9000)
            throw CardRefused(sw);
        return answer;
    }

    Bytes TokenCard::ReadOutput(Applet a, std::span<const std::uint8_t> length_answer)
    {
        if (length_answer.size() != 2)
            throw TransportError("card: malformed length");
        const std::size_t total = U16(length_answer, 0);
        Bytes out;
        out.reserve(total);
        while (out.size() < total)
        {
            const Bytes part = Command(a, kInsRead, static_cast<std::uint16_t>(out.size()), {}, true, kReadPiece);
            if (part.empty() || part.size() > total - out.size())
                throw TransportError("card: malformed output");
            out.insert(out.end(), part.begin(), part.end());
        }
        return out;
    }

    void TokenCard::WriteInput(Applet a, std::span<const std::uint8_t> bytes, std::size_t max)
    {
        if (bytes.size() > max)
            throw std::length_error("more input than the card's buffer holds");
        // Offset 0 starts the buffer again, so an empty input is one empty piece.
        std::size_t off = 0;
        do
        {
            const std::size_t n = std::min(kPiece, bytes.size() - off);
            Command(a, kInsWrite, static_cast<std::uint16_t>(off), bytes.subspan(off, n), false);
            off += n;
        } while (off < bytes.size());
    }

    // Every applet's INFO starts u8 version 1, u8 flags (1 key made, 2 PIN
    // verified), u8 PIN tries left; the PIN is the card's, the same in all.
    TokenInfo TokenCard::Info()
    {
        const Operation op(*this);
        TokenInfo i;
        i.mlkem_applet = Has(Applet::MlKem);
        i.ec_applet = Has(Applet::Ec);
        i.hss_applet = Has(Applet::Hss);
        auto info = [&](Applet app, std::size_t size)
        {
            const Bytes a = Command(app, kInsInfo, 0, {}, true);
            if (a.size() != size || a[0] != 1)
                throw TransportError("card: a token applet of an unknown version");
            i.pin_verified = a[1] & 2;
            i.pin_tries = a[2];
            return a;
        };
        // The selected applet first, so that INFO costs no SELECT when one is enough.
        bool done[3] = {};
        for (Applet app : {AnyApplet(), Applet::MlKem, Applet::Ec, Applet::Hss})
        {
            const int k = static_cast<int>(app);
            if (!Has(app) || done[k])
                continue;
            done[k] = true;
            if (app == Applet::MlKem)
            {
                const Bytes a = info(app, 6);
                i.has_mlkem = a[1] & 1;
                i.decapsulations_left = U16(a, 3);
                i.mlkem_kept = a[5];
            }
            else if (app == Applet::Ec)
                i.has_ec = info(app, 3)[1] & 1;
            else
            {
                const Bytes a = info(app, 9);
                i.has_hss = a[1] & 1;
                i.lms_height = a[3];
                i.winternitz = a[4];
                i.next_signature = U16(a, 5);
                i.signatures = U16(a, 7);
            }
        }
        return i;
    }

    void TokenCard::VerifyPin(std::span<const std::uint8_t> pin)
    {
        const Operation op(*this);
        if (pin.size() > 255)
            throw CardRefused(0x63C0);
        Command(AnyApplet(), kInsVerifyPin, 0, pin, false);
    }

    void TokenCard::Logout()
    {
        const Operation op(*this);
        Command(AnyApplet(), kInsLogout, 0, {}, false);
    }

    void TokenCard::GenerateHss()
    {
        for (;;)
        {
            // One transaction per step: a height-10 key takes 50 minutes, and
            // the card keeps its progress between steps.
            const Operation op(*this);
            const Bytes a = Command(Applet::Hss, kInsHssGenerateStep, 0, {}, true);
            if (a.size() != 4 || U16(a, 2) == 0 || U16(a, 0) > U16(a, 2))
                throw TransportError("card: malformed key generation answer");
            if (U16(a, 0) == U16(a, 2))
                return;
        }
    }

    Bytes TokenCard::HssPublicKey()
    {
        const Operation op(*this);
        Bytes a = Command(Applet::Hss, kInsHssPublicKey, 0, {}, true);
        if (a.size() != kHssPublicKeySize)
            throw TransportError("card: malformed HSS public key");
        return a;
    }

    Bytes TokenCard::HssSign(std::span<const std::uint8_t> message)
    {
        const Operation op(*this);
        WriteInput(Applet::Hss, message, kMaxMessage);
        return ReadOutput(Applet::Hss, Command(Applet::Hss, kInsHssSign, 0, {}, true));
    }

    void TokenCard::GenerateMlKem()
    {
        const Operation op(*this);
        Command(Applet::MlKem, kInsMlKemGenerate, 0, {}, false);
    }

    Bytes TokenCard::MlKemPublicKey()
    {
        const Operation op(*this);
        Bytes a = ReadOutput(Applet::MlKem, Command(Applet::MlKem, kInsMlKemPublicKey, 0, {}, true));
        if (a.size() != kMlKemPublicKeySize)
            throw TransportError("card: malformed ML-KEM public key");
        return a;
    }

    Bytes TokenCard::MlKemDecapsulate(std::span<const std::uint8_t> ciphertext)
    {
        const Operation op(*this);
        WriteInput(Applet::MlKem, ciphertext, kMlKemCiphertextSize);
        Bytes a = Command(Applet::MlKem, kInsMlKemDecapsulate, 0, {}, true);
        if (a.size() != kMlKemSecretSize)
            throw TransportError("card: malformed ML-KEM secret");
        return a;
    }

    void TokenCard::GenerateEc()
    {
        const Operation op(*this);
        Command(Applet::Ec, kInsEcGenerate, 0, {}, false);
    }

    Bytes TokenCard::EcPublicKey()
    {
        const Operation op(*this);
        Bytes a = Command(Applet::Ec, kInsEcPublicKey, 0, {}, true);
        if (a.size() != kEcPointSize || a[0] != 0x04)
            throw TransportError("card: malformed P-384 public key");
        return a;
    }

    Bytes TokenCard::EcAgree(std::span<const std::uint8_t> point)
    {
        const Operation op(*this);
        Bytes a = Command(Applet::Ec, kInsEcdh, 0, point, true);
        if (a.size() != kEcSecretSize)
            throw TransportError("card: malformed P-384 secret");
        return a;
    }

} // namespace pqctoken
