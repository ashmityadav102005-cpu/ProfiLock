import uuid
from dataclasses import dataclass


@dataclass(frozen=True)
class Incident:
    id: str
    user_id: int
    session_id: str
    occurred_at: float
    face_count: int


class IncidentGate:
    """Emit once per episode and rearm after two seconds of usable clear frames."""

    def __init__(self, user_id, session_id):
        self.user_id = user_id
        self.session_id = session_id
        self.latched = False
        self.clear_since = None
        self.last_frame = None

    def observe(self, *, multi, clear, clock, occurred_at, face_count):
        if self.last_frame is None or clock - self.last_frame > 1.5:
            self.clear_since = None
        self.last_frame = clock
        if multi:
            self.clear_since = None
            if not self.latched:
                self.latched = True
                return Incident(uuid.uuid4().hex, self.user_id, self.session_id, occurred_at, face_count)
        elif clear:
            if self.clear_since is None:
                self.clear_since = clock
            elif clock - self.clear_since >= 2:
                self.latched = False
        else:
            self.clear_since = None
        return None
