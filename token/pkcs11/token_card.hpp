// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

// token_card.hpp - the token applets' commands, as C++ calls: one applet per
// algorithm (token/ec, token/mlkem, token/hss), any of them on one card, all
// sharing the card's GlobalPlatform PIN.
//
// A Transport carries one command APDU to the card and brings back the answer.
// There are two: the jCardSim simulator, started as a child process
// (token/sim/TokenSimHost.java), and a PC/SC card reader (pcsc.cpp).

#ifndef PQC_TOKEN_CARD_HPP
#define PQC_TOKEN_CARD_HPP

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <sys/types.h>
#include <vector>

namespace pqctoken
{
    using Bytes = std::vector<std::uint8_t>;

    // The card answered with a status word other than 9000.
    class CardRefused : public std::runtime_error
    {
    public:
        explicit CardRefused(std::uint16_t sw);
        std::uint16_t sw() const noexcept { return sw_; }

    private:
        std::uint16_t sw_;
    };

    // The card could not be reached, or answered nonsense.
    class TransportError : public std::runtime_error
    {
    public:
        using std::runtime_error::runtime_error;
    };

    class Transport
    {
    public:
        virtual ~Transport() = default;
        // One command APDU; the answer is its data followed by the status word.
        virtual Bytes Transmit(std::span<const std::uint8_t> apdu) = 0;
        // Around each of TokenCard's operations, so that no other program's
        // commands come between its commands. Begin answers whether another
        // program may have used the card since End: then which applet is
        // selected is unknown, and the applets' input buffers are gone.
        virtual bool Begin() { return false; }
        virtual void End() noexcept {}
        // Where the card is, for the slot description, and the card's serial
        // number for the token's (empty if unknown).
        virtual std::string Description() const = 0;
        virtual std::string Serial() const { return {}; }
    };

    // One applet to install in the simulator: "ec", "mlkem" or "hss", and its
    // install parameters (perhaps with the PIN).
    struct SimInstall
    {
        std::string applet;
        Bytes data;
    };

    // The applets in jCardSim, in a child process: `java -cp <classpath>
    // TokenSimHost`, then one install line each (the install parameters go over
    // the pipe, not the command line).
    class SimTransport final : public Transport
    {
    public:
        SimTransport(const std::string &java, const std::string &classpath, std::span<const SimInstall> installs);
        ~SimTransport() override;
        SimTransport(const SimTransport &) = delete;
        SimTransport &operator=(const SimTransport &) = delete;
        Bytes Transmit(std::span<const std::uint8_t> apdu) override;
        std::string Description() const override { return "PqcToken in the jCardSim simulator"; }
        std::string Serial() const override { return "simulator"; }

    private:
        std::string Line(const std::string &out);
        pid_t pid_ = -1;
        int fd_ = -1;
        std::string pending_;
    };

    enum class Applet
    {
        MlKem,
        Ec,
        Hss
    };

    struct TokenInfo
    {
        // The applets on the card.
        bool mlkem_applet = false;
        bool ec_applet = false;
        bool hss_applet = false;
        // Their keys, once made.
        bool has_mlkem = false;
        bool has_ec = false;
        bool has_hss = false;
        // The card's PIN, shared by the applets.
        bool pin_verified = false;
        unsigned pin_tries = 0;
        unsigned decapsulations_left = 0;
        unsigned mlkem_kept = 0;      // polynomials the ML-KEM applet keeps, 0 to 4 (speed only)
        unsigned lms_height = 0;      // 5 or 10
        unsigned winternitz = 0;      // 4 or 8
        unsigned next_signature = 0;
        unsigned signatures = 0;      // 2^height
    };

    inline constexpr std::size_t kHssPublicKeySize = 60;
    inline constexpr std::size_t kMlKemPublicKeySize = 1568;
    inline constexpr std::size_t kMlKemCiphertextSize = 1568;
    inline constexpr std::size_t kMlKemSecretSize = 32;
    inline constexpr std::size_t kEcPointSize = 97;  // uncompressed P-384 point
    inline constexpr std::size_t kEcSecretSize = 48; // its X coordinate
    inline constexpr std::size_t kMaxMessage = 2048; // the HSS applet's input buffer

    // Bytes of an HSS signature from this token: u32 0, then the LMS signature.
    std::size_t HssSignatureSize(const TokenInfo &info);

    class TokenCard
    {
    public:
        // Finds the token applets on the card; throws if there are none.
        explicit TokenCard(std::unique_ptr<Transport> transport);

        bool Has(Applet a) const; // whether the card has that applet
        std::string Description() const { return transport_->Description(); }
        std::string Serial() const { return transport_->Serial(); }
        TokenInfo Info();
        void VerifyPin(std::span<const std::uint8_t> pin);
        void Logout();

        void GenerateHss();   // every step of key generation
        Bytes HssPublicKey(); // 60 bytes
        Bytes HssSign(std::span<const std::uint8_t> message);

        void GenerateMlKem();
        Bytes MlKemPublicKey(); // 1568 bytes
        Bytes MlKemDecapsulate(std::span<const std::uint8_t> ciphertext);

        void GenerateEc();
        Bytes EcPublicKey(); // 97 bytes
        Bytes EcAgree(std::span<const std::uint8_t> point);

    private:
        // One operation: the transport's Begin and End around it (an operation
        // inside another joins it).
        class Operation
        {
        public:
            explicit Operation(TokenCard &card);
            ~Operation();
            Operation(const Operation &) = delete;
            Operation &operator=(const Operation &) = delete;

        private:
            TokenCard &card_;
        };

        Applet AnyApplet() const; // for the PIN, which every applet shares
        void Select(Applet a);
        Bytes Command(Applet a, std::uint8_t ins, std::uint16_t p1p2, std::span<const std::uint8_t> data,
                      bool want_answer, std::uint8_t le = 0); // le 0 = up to 256 bytes
        Bytes ReadOutput(Applet a, std::span<const std::uint8_t> length_answer);
        void WriteInput(Applet a, std::span<const std::uint8_t> bytes, std::size_t max);

        std::unique_ptr<Transport> transport_;
        bool present_[3] = {};
        int selected_ = -1;
        int depth_ = 0; // operations open
    };

    // The first card with a token applet in a PC/SC reader whose name contains
    // `reader` (any reader if empty), through pcsc-lite's libpcsclite.so.1,
    // loaded when needed. Null if there is no such library, reader or card.
    std::unique_ptr<TokenCard> OpenPcscToken(const std::string &reader);

} // namespace pqctoken

#endif // PQC_TOKEN_CARD_HPP
