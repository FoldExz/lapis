"""S11 soak executors."""

from .s11_soak import S11SoakExecutor, _exec_s11, _sample_map_entries, _sample_process_resources

EXECUTORS = {
    "S11": S11SoakExecutor(),
}

__all__ = [
    "EXECUTORS",
    "S11SoakExecutor",
    "_exec_s11",
    "_sample_map_entries",
    "_sample_process_resources",
]
