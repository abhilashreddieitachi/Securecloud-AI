"""Multi-cloud fragment storage with replication and self-healing.

Fragment i is stored on node i % N and on node (i+1) % N, so losing (or
tampering with) any single cloud node never loses data. On read, every copy
is checked against its SHA-256; a bad copy is replaced from the good replica.
Nodes are folders by default; any object with put/get/delete can be a node.
"""
import hashlib
import os


class FolderNode:
    def __init__(self, name: str, root: str):
        self.name, self.root = name, os.path.join(root, name)
        os.makedirs(self.root, exist_ok=True)

    def _p(self, key: str) -> str:
        return os.path.join(self.root, key)

    def put(self, key: str, data: bytes):
        with open(self._p(key), "wb") as fh:
            fh.write(data)

    def get(self, key: str):
        try:
            with open(self._p(key), "rb") as fh:
                return fh.read()
        except FileNotFoundError:
            return None

    def delete(self, key: str):
        try:
            os.remove(self._p(key))
        except FileNotFoundError:
            pass


class MultiCloudStorage:
    def __init__(self, root: str, node_names=("cloud-a", "cloud-b", "cloud-c"), replicas=2):
        self.nodes = [FolderNode(n, root) for n in node_names]
        self.replicas = min(replicas, len(self.nodes))

    @staticmethod
    def _key(file_id: int, idx: int) -> str:
        return f"f{int(file_id)}_{int(idx)}.bin"

    def placement(self, idx: int):
        return [(idx + r) % len(self.nodes) for r in range(self.replicas)]

    def put(self, file_id, frags):
        layout = []
        for i, frag in enumerate(frags):
            nodes = self.placement(i)
            for n in nodes:
                self.nodes[n].put(self._key(file_id, i), frag)
            layout.append([self.nodes[n].name for n in nodes])
        return layout

    def get(self, file_id, count, hashes):
        """Returns (data, repaired_count). Raises IntegrityError-like ValueError."""
        out, repaired = [], 0
        for i in range(count):
            key, good, bad = self._key(file_id, i), None, []
            for n in self.placement(i):
                blob = self.nodes[n].get(key)
                if blob is not None and hashlib.sha256(blob).hexdigest() == hashes[i]:
                    good = good or blob
                else:
                    bad.append(n)
            if good is None:
                raise ValueError(f"fragment {i + 1}: every replica is missing or tampered")
            for n in bad:                     # self-heal
                self.nodes[n].put(key, good)
                repaired += 1
            out.append(good)
        return b"".join(out), repaired

    def delete(self, file_id, count):
        for i in range(count):
            for n in self.placement(i):
                self.nodes[n].delete(self._key(file_id, i))

    def health(self):
        res = []
        for node in self.nodes:
            files = os.listdir(node.root)
            res.append({"name": node.name, "fragments": len(files),
                        "bytes": sum(os.path.getsize(os.path.join(node.root, f)) for f in files)})
        return res
