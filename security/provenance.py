"""数据对象注册与父子血缘追踪（对象级 + 字段级）。

- 同一个 artifact_id 不可被重写或覆盖；
- parents 必须引用真实存在的已注册父节点，且禁止形成环；
- 跨 workflow 冒用：get/children 默认要求 workflow 一致，不一致视为不可见；
- field_lineage 只保留 JSON Pointer 路径与标签，不含明文字段值。
"""
from __future__ import annotations

from .models import Artifact


def pointer_escape(segment: str) -> str:
    """JSON Pointer 段转义：~ -> ~0，/ -> ~1。"""
    return str(segment).replace("~", "~0").replace("/", "~1")


def pointer_unescape(segment: str) -> str:
    return str(segment).replace("~1", "/").replace("~0", "~")


class ProvenanceRegistry:
    def __init__(self) -> None:
        self._artifacts: dict[str, Artifact] = {}
        self._data: dict[str, object] = {}
        # B3 消融与审计需要：本 workflow 是否读取过 CONFIDENTIAL 数据
        self.touched_confidential = False

    def register(self, artifact: Artifact, data: object = None) -> bool:
        """注册新数据对象；重复 id / 缺失父节点 / 环引用均拒绝。"""
        if artifact.artifact_id in self._artifacts:
            return False
        for parent in artifact.parents:
            if parent not in self._artifacts:
                raise ValueError(f"父节点未注册: {parent}")
            if self._would_form_cycle(artifact.artifact_id, parent):
                raise ValueError(f"引用父节点 {parent} 会形成环")
        if artifact.sensitivity == "CONFIDENTIAL":
            self.touched_confidential = True
        self._artifacts[artifact.artifact_id] = artifact
        self._data[artifact.artifact_id] = data
        return True

    def _would_form_cycle(self, new_id: str, parent_id: str) -> bool:
        seen: set[str] = set()
        current = self._artifacts.get(parent_id)
        while current is not None and current.artifact_id not in seen:
            seen.add(current.artifact_id)
            if current.artifact_id == new_id:
                return True
            current = (self._artifacts.get(current.parents[0])
                       if current.parents else None)
        return False

    def get(self, artifact_id: str, workflow_id: str | None = None) -> Artifact | None:
        artifact = self._artifacts.get(artifact_id)
        if artifact is None:
            return None
        # 跨 workflow 冒用：其他工作流的对象对本 workflow 不可见
        if workflow_id is not None and artifact.workflow_id != workflow_id:
            return None
        return artifact

    def get_data(self, artifact_id: str, workflow_id: str | None = None):
        artifact = self.get(artifact_id, workflow_id)
        if artifact is None:
            return None
        return self._data.get(artifact_id)

    def parents(self, artifact_id: str, workflow_id: str | None = None) -> list[str]:
        artifact = self.get(artifact_id, workflow_id)
        return list(artifact.parents) if artifact else []

    def children(self, artifact_id: str, workflow_id: str | None = None) -> list[str]:
        out = []
        for aid, a in self._artifacts.items():
            if artifact_id in a.parents:
                if workflow_id is None or a.workflow_id == workflow_id:
                    out.append(aid)
        return out

    def lineage(self, artifact_id: str, workflow_id: str | None = None) -> dict:
        """对象级血缘链（脱敏：只含元数据与字段路径，不含原始值）。"""
        artifact = self.get(artifact_id, workflow_id)
        if artifact is None:
            return {"artifact_id": artifact_id, "found": False}
        chain = []
        current = artifact
        while current is not None:
            chain.append({
                "artifact_id": current.artifact_id,
                "source_tool": current.source_tool,
                "sensitivity": current.sensitivity,
                "purpose": current.purpose,
                "workflow_id": current.workflow_id,
                "transform_id": current.transform_id,
                "transform_version": current.transform_version,
                "trusted": current.trusted,
                "created_by": current.created_by,
            })
            current = (self.get(current.parents[0], workflow_id)
                       if current.parents else None)
        return {"artifact_id": artifact_id, "found": True, "chain": chain}

    def dump(self, workflow_id: str | None = None) -> list[dict]:
        out = []
        for a in self._artifacts.values():
            if workflow_id is None or a.workflow_id == workflow_id:
                out.append(a.to_public())
        return out
