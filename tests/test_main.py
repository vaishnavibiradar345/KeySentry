import unittest
from collections import OrderedDict
from unittest.mock import patch

from main import _prune_seen_events


class MainTests(unittest.TestCase):
    def test_seen_events_are_pruned_by_age_and_size(self):
        seen_events = OrderedDict(
            [
                (("old",), 1),
                (("recent-1",), 11),
                (("recent-2",), 12),
                (("recent-3",), 13),
            ]
        )

        with patch("main.EVENT_CACHE_TTL_SECONDS", 5), patch("main.EVENT_CACHE_MAX_SIZE", 2):
            _prune_seen_events(seen_events, now=16)

        self.assertEqual(
            [(("recent-2",), 12), (("recent-3",), 13)],
            list(seen_events.items()),
        )


if __name__ == "__main__":
    unittest.main()
