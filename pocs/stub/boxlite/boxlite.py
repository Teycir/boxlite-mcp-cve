"""Runtime singleton stand-in used by BoxManagementHandler."""
import time
from dataclasses import dataclass, field


@dataclass
class _Info:
    id: str
    name: str = None
    state: str = "running"
    image: str = None
    cpus: int = None
    memory_mib: int = None
    created_at: str = ""


@dataclass
class _Metrics:
    num_running_boxes: int = 0
    boxes_created_total: int = 0
    boxes_failed_total: int = 0
    total_commands_executed: int = 0
    total_exec_errors: int = 0


class Boxlite:
    _instance = None
    _boxes = {}

    def __init__(self):
        self._metrics = _Metrics()

    @classmethod
    def default(cls):
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def register(cls, box):
        cls._boxes[box.id] = box
        inst = cls.default()
        inst._metrics.boxes_created_total += 1
        inst._metrics.num_running_boxes = len(cls._boxes)

    @classmethod
    def unregister(cls, box_id):
        cls._boxes.pop(box_id, None)
        inst = cls.default()
        inst._metrics.num_running_boxes = len(cls._boxes)

    def list_info(self):
        out = []
        for b in self._boxes.values():
            out.append(_Info(
                id=b.id,
                name=b.name,
                state="running",
                image=b.kwargs.get("image"),
                cpus=b.kwargs.get("cpus") or b.kwargs.get("cpu"),
                memory_mib=b.kwargs.get("memory_mib") or b.kwargs.get("memory"),
                created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            ))
        return out

    def get_info(self, box_id):
        b = self._boxes.get(box_id)
        if b is None:
            raise RuntimeError(f"Box '{box_id}' not found")
        return _Info(id=b.id, name=b.name, state="running",
                     image=b.kwargs.get("image"),
                     cpus=b.kwargs.get("cpus") or b.kwargs.get("cpu"),
                     memory_mib=b.kwargs.get("memory_mib") or b.kwargs.get("memory"))

    def get(self, box_id):
        return self._boxes.get(box_id)

    def remove(self, box_id, force=False):
        if box_id not in self._boxes and not force:
            raise RuntimeError(f"Box '{box_id}' not found")
        self._boxes.pop(box_id, None)
        self._metrics.num_running_boxes = len(self._boxes)

    def metrics(self):
        self._metrics.num_running_boxes = len(self._boxes)
        return self._metrics
