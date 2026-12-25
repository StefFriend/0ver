"""A file whose given sectors fail to read or write, like a damaged drive."""


class FaultyFile:
    def __init__(self, path, mode, bad_read=(), bad_write=(), sector=512):
        self._f = open(path, mode, buffering=0)
        self.bad_read, self.bad_write, self.sector = set(bad_read), set(bad_write), sector

    def _check(self, bad, length):
        first = self._f.tell() // self.sector
        last = (self._f.tell() + length - 1) // self.sector
        if any(first <= s <= last for s in bad):
            raise OSError(5, "I/O error")

    def seek(self, *a):
        return self._f.seek(*a)

    def read(self, n):
        self._check(self.bad_read, n)
        return self._f.read(n)

    def write(self, data):
        self._check(self.bad_write, len(data))
        return self._f.write(data)

    def fileno(self):
        return self._f.fileno()

    def close(self):
        self._f.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
