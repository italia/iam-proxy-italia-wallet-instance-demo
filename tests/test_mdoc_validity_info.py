"""Order of the MSO validityInfo timestamps (ISO 18013-5 9.1.2.4)."""

import unittest
from datetime import datetime, timedelta, timezone

from app.utils.cborUtils import _check_validity_info

NOW = datetime.now(timezone.utc)


def _validity(signed: int, valid_from: int, valid_until: int) -> dict:
    """validityInfo with the three timestamps given as days from now."""
    return {
        "signed": NOW + timedelta(days=signed),
        "validFrom": NOW + timedelta(days=valid_from),
        "validUntil": NOW + timedelta(days=valid_until),
    }


class ValidityInfoTests(unittest.TestCase):
    def test_valid_from_equal_to_or_later_than_signed_is_accepted(self):
        _check_validity_info(_validity(-2, -2, 1))
        _check_validity_info(_validity(-2, -1, 1))

    def test_inconsistent_or_out_of_range_timestamps_are_rejected(self):
        for reason, validity in {
            "'validFrom' is not within": _validity(-1, -2, 1),
            "'validFrom' is in the future": _validity(-1, 1, 2),
            "'validUntil' has already expired": _validity(-3, -2, -1),
        }.items():
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                _check_validity_info(validity)


if __name__ == "__main__":
    unittest.main()
