import unittest
import zlib

try:
    import numpy as np
    from scipy.signal import resample_poly
    from acoustic_receiver import decode, ID, PAYLOAD, RATE
    HAS_ACOUSTIC_DEPS = True
except ModuleNotFoundError:
    HAS_ACOUSTIC_DEPS = False


def waveform(address=None, corrupt=False):
    addr = ID if address is None else address
    frame = b"MCA1" + addr + len(PAYLOAD).to_bytes(2, "big") + PAYLOAD
    frame += zlib.crc32(frame).to_bytes(4, "big")
    if corrupt:
        frame = frame[:-1] + bytes([frame[-1] ^ 1])
    bits = np.concatenate([np.tile([0, 1], 50), np.unpackbits(np.frombuffer(frame, dtype=np.uint8))])
    t = np.arange(40) / RATE
    return np.concatenate([np.sin(2 * np.pi * (2000 if b else 1200) * t) for b in bits])


@unittest.skipUnless(HAS_ACOUSTIC_DEPS, "Optional acoustic dependencies (numpy, scipy) not installed")
class AcousticTests(unittest.TestCase):
    def test_clean(self):
        np.testing.assert_array_equal(decode(np.r_[np.zeros(1603), waveform(), np.zeros(2400)]), PAYLOAD)

    def test_clipping_noise_and_resampling(self):
        x = waveform()
        x[:1200] = 0
        x = np.r_[np.zeros(1607), x, np.zeros(2400)]
        t = np.arange(len(x)) / RATE
        x += 0.15 * np.sin(2 * np.pi * 50 * t) + np.random.default_rng(7).normal(0, 0.025, len(x))
        self.assertEqual(decode(resample_poly(x, 6, 1), 48000), PAYLOAD)

    def test_wrong_address(self):
        with self.assertRaises(ValueError):
            decode(waveform(bytes(32)))

    def test_bad_crc(self):
        with self.assertRaises(ValueError):
            decode(waveform(corrupt=True))

    def test_silence(self):
        with self.assertRaises(ValueError):
            decode(np.zeros(24000))


if __name__ == "__main__":
    unittest.main()
