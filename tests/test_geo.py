import unittest

from defenderforge.geo import haversine_km, implied_speed_kmh

CASABLANCA = (33.5731, -7.5898)
PARIS = (48.8566, 2.3522)
RABAT = (34.0209, -6.8416)


class TestGeo(unittest.TestCase):
    def test_same_point_zero(self):
        self.assertAlmostEqual(haversine_km(*CASABLANCA, *CASABLANCA), 0.0)

    def test_casablanca_paris_distance(self):
        d = haversine_km(*CASABLANCA, *PARIS)
        self.assertTrue(1800 < d < 2000, d)

    def test_casablanca_rabat_short(self):
        d = haversine_km(*CASABLANCA, *RABAT)
        self.assertTrue(70 < d < 100, d)

    def test_symmetry(self):
        self.assertAlmostEqual(haversine_km(*CASABLANCA, *PARIS),
                               haversine_km(*PARIS, *CASABLANCA))

    def test_implied_speed(self):
        self.assertAlmostEqual(implied_speed_kmh(900, 3600), 900.0)
        self.assertAlmostEqual(implied_speed_kmh(450, 1800), 900.0)

    def test_implied_speed_nonpositive_delta(self):
        self.assertIsNone(implied_speed_kmh(100, 0))
        self.assertIsNone(implied_speed_kmh(100, -5))


if __name__ == "__main__":
    unittest.main()
