// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Hugo Hurskainen

// token_card.hpp - the PqcToken applet's commands (token/applet), as C++ calls.
//
// A Transport carries one command APDU to the card and brings back the answer.
// Today there is one: the jCardSim simulator, started as a child process
// (token/sim/TokenSimHost.java). A PC/SC card reader will be a second one.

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
    };

    // The applet in jCardSim, in a child process: `java -cp <classpath>
    // TokenSimHost`, then the install line with `install_data` (the applet's
    // install parameters, PIN included; they go over the pipe, not the command line).
    class SimTransport final : public Transport
    {
    public:
        SimTransport(const std::string &java, const std::string &classpath, std::span<const std::uint8_t> install_data);
        ~SimTransport() override;
        SimTransport(const SimTransport &) = delete;
        SimTransport &operator=(const SimTransport &) = delete;
        Bytes Transmit(std::span<const std::uint8_t> apdu) override;

    private:
        std::string Line(const std::string &out);
        pid_t pid_ = -1;
        int fd_ = -1;
        std::string pending_;
    };

    struct TokenInfo
    {
        bool has_hss = false;
        bool has_mlkem = false;
        bool has_ec = false;
        bool pin_verified = false;
        unsigned pin_tries = 0;
        unsigned lms_height = 0;      // 5 or 10
        unsigned winternitz = 0;      // 4 or 8
        unsigned next_signature = 0;
        unsigned signatures = 0;      // 2^height
        unsigned decapsulations_left = 0;
    };

    inline constexpr std::size_t kHssPublicKeySize = 60;
    inline constexpr std::size_t kMlKemPublicKeySize = 1568;
    inline constexpr std::size_t kMlKemCiphertextSize = 1568;
    inline constexpr std::size_t kMlKemSecretSize = 32;
    inline constexpr std::size_t kEcPointSize = 97;  // uncompressed P-384 point
    inline constexpr std::size_t kEcSecretSize = 48; // its X coordinate
    inline constexpr std::size_t kMaxMessage = 2048; // the applet's input buffer

    // Bytes of an HSS signature from this token: u32 0, then the LMS signature.
    std::size_t HssSignatureSize(const TokenInfo &info);

    class TokenCard
    {
    public:
        explicit TokenCard(std::unique_ptr<Transport> transport);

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
        Bytes Command(std::uint8_t ins, std::uint16_t p1p2, std::span<const std::uint8_t> data, bool want_answer);
        Bytes ReadOutput(std::span<const std::uint8_t> length_answer);
        void WriteInput(std::span<const std::uint8_t> bytes);

        std::unique_ptr<Transport> transport_;
    };

} // namespace pqctoken

#endif // PQC_TOKEN_CARD_HPP
