#include <cstddef>
#include <cstdint>
#include <span>

extern "C" void check_delivery(std::uint16_t size, std::uint8_t fragment, std::uint8_t fill);
extern "C" void check_session(std::uint16_t seed);
extern "C" void check_sftp(std::uint16_t size, std::uint8_t selector, std::uint8_t fill);

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *input, std::size_t count) {
    if (count != 4) return 0;
    const std::span<const std::uint8_t, 4> sample(input, count);
    const auto size = static_cast<std::uint16_t>((sample[0] << 8) | sample[1]);
#if HS_CORPUS == 63
    check_delivery(size, sample[2], sample[3]);
#elif HS_CORPUS == 64
    check_session(size);
#elif HS_CORPUS == 65
    check_sftp(size, sample[2], sample[3]);
#else
#error Unknown delivery corpus
#endif
    return 0;
}
