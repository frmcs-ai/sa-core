/* GTP-U framing regressions. Standalone: no DPDK or privileges required. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "upf_gtpu.h"

int main(void)
{
    const uint8_t payload[] = {0x45, 0, 0, 4};
    uint8_t packet[32];
    gtpu_decoded_t decoded;
    for (uint8_t qfi = 0; qfi <= 9; qfi += 9) {
        int n = gtpu_encode(packet, sizeof(packet), 0x12345678, qfi,
                            payload, sizeof(payload));
        assert(n == (qfi ? 20 : 12));
        assert(gtpu_decode(packet, (uint16_t)n, &decoded) == 0);
        assert(decoded.teid == 0x12345678 && decoded.qfi == qfi);
        assert(decoded.payload_len == sizeof(payload));
        assert(memcmp(decoded.payload, payload, sizeof(payload)) == 0);
        assert(gtpu_decode(packet, (uint16_t)(n - 1), &decoded) < 0);
        assert(gtpu_decode(packet, (uint16_t)(n + 1), &decoded) < 0);
    }
    /* The allocations are exact-sized so ASan detects premature reads. */
    uint8_t truncated[] = {0x34, 0xff, 0, 5, 0, 0, 0, 1,
                           0, 0, 0, 0x85, 255};
    assert(gtpu_decode(truncated, sizeof(truncated), &decoded) < 0);
    truncated[12] = 1;
    assert(gtpu_decode(truncated, sizeof(truncated), &decoded) < 0);
    truncated[12] = 0;
    assert(gtpu_decode(truncated, sizeof(truncated), &decoded) < 0);
    uint8_t dangling[] = {0x34, 0xff, 0, 8, 0, 0, 0, 1,
                          0, 0, 0, 0x85, 1, 0, 9, 0x85};
    assert(gtpu_decode(dangling, sizeof(dangling), &decoded) < 0);
    assert(gtpu_encode(packet, sizeof(packet), 1, 64, payload, sizeof(payload)) < 0);
    assert(gtpu_encode(packet, sizeof(packet), 1, 9, payload, UINT16_MAX) < 0);
    assert(gtpu_encode(packet, sizeof(packet), 1, 0, payload, UINT16_MAX) < 0);
    assert(gtpu_encode(packet, 8, 1, 0, payload, sizeof(payload)) < 0);
    puts("GTP-U framing regressions passed");
    return 0;
}
