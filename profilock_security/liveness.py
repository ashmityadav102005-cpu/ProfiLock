"""Active head-turn liveness check.

The original check only required the spread of head-yaw readings in the last six seconds to
reach a threshold. Two weaknesses followed from that:

1. Yaw was recorded for *any* face, matched or not, so a different live person could perform
   the head turn while a photo of the account holder satisfied the identity match.
2. Readings were not required to be continuous, so swapping between two photos (one facing
   left, one facing right) produced the required spread without any real movement.

This module only counts yaw samples whose frame also matched the enrolled template, evaluates
only the most recent *continuous* run of such samples, and requires a genuine reversal: the head
turns one way and then back the other way. This raises the bar against printed photos and photo swaps.
It is NOT presentation-attack detection: a video replay of the account holder turning their
head, a screen replay, or a realistic 3D mask can still pass. See the security report.
"""
WINDOW_SECONDS = 6.0     # only consider recent movement
MAX_GAP_SECONDS = 0.6    # a longer gap (face lost, photo swap) restarts the trajectory
MAX_STEP = 0.20          # yaw-ratio change allowed between consecutive samples
MIN_SAMPLES = 6
LEG_FRACTION = 0.5       # each of two opposite movements must cover half the required turn


def _sample(item):
    """Accept (t, yaw, matched) and legacy (t, yaw) tuples. Legacy samples count as unmatched."""
    if len(item) >= 3:
        return float(item[0]), float(item[1]), bool(item[2])
    return float(item[0]), float(item[1]), False


def continuous_matched_run(samples, now, window=WINDOW_SECONDS):
    """Return yaw values from the latest continuous run of matched samples inside the window."""
    recent = [_sample(s) for s in samples]
    recent = [s for s in recent if now - s[0] < window]
    run = []
    previous = None
    for t, yaw, matched in recent:
        if not matched:
            run, previous = [], None
            continue
        if previous is not None and (t - previous[0] > MAX_GAP_SECONDS or abs(yaw - previous[1]) > MAX_STEP):
            run = []
        run.append(yaw)
        previous = (t, yaw)
    return run


def progress(samples, now, needed):
    """Fraction (0..1) of the required head turn completed, for the progress bar."""
    run = continuous_matched_run(samples, now)
    if len(run) < 3 or needed <= 0:
        return 0.0
    return min((max(run) - min(run)) / needed, 1.0)


def legs(values, hysteresis):
    """Split a yaw trajectory into monotonic movements ("legs"), ignoring jitter below the hysteresis.
    Returns the absolute size of each leg in order, including the leg still in progress."""
    if not values:
        return []
    out, start, extreme, direction = [], values[0], values[0], 0
    for v in values[1:]:
        if direction == 0:                       # not yet moving: wait for a clear first movement
            if abs(v - start) > hysteresis:
                direction, extreme = (1 if v > start else -1), v
        elif direction == 1:                     # moving up: extend, or reverse on a clear drop
            if v > extreme:
                extreme = v
            elif extreme - v > hysteresis:
                out.append(extreme - start)
                start, extreme, direction = extreme, v, -1
        else:                                    # moving down: extend, or reverse on a clear rise
            if v < extreme:
                extreme = v
            elif v - extreme > hysteresis:
                out.append(start - extreme)
                start, extreme, direction = extreme, v, 1
    out.append(abs(extreme - start))
    return out


def passed(samples, now, needed):
    """Pass only for a continuous matched run that turns one way and then back the other way,
    each movement covering at least LEG_FRACTION of the required head turn."""
    run = continuous_matched_run(samples, now)
    if len(run) < MIN_SAMPLES or max(run) - min(run) < needed:
        return False
    moves = legs(run, needed * 0.25)
    leg = needed * LEG_FRACTION
    return any(a >= leg and b >= leg for a, b in zip(moves, moves[1:]))
