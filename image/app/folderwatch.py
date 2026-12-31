"""Lets the watcher sleep until something changes in a folder (Linux inotify), instead of looking every so often."""
import ctypes, os, select
CLOSE_WRITE, MOVED_FROM, MOVED_TO, CREATE, DELETE, ONLYDIR = 0x8, 0x40, 0x80, 0x100, 0x200, 0x1000000

class FolderWatch:
    def __init__(self, wanted=True):
        self.libc = ctypes.CDLL(None, use_errno=True); self.known, self.works = set(), True
        self.fd = self.libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0 or not wanted: self.works = False

    def add(self, folder):
        """True if this folder wasn't watched yet: something may have changed in it before now"""
        if not self.works: return False
        n = self.libc.inotify_add_watch(self.fd, os.fsencode(folder), CLOSE_WRITE | MOVED_FROM | MOVED_TO | CREATE | DELETE | ONLYDIR)
        if n < 0:
            e = ctypes.get_errno()
            if e in (2, 20): return True                       # gone again: look once more
            self.works = False; print(f"can't be woken by changes ({os.strerror(e)}), so only looking regularly", flush=True); return False
        new = n not in self.known; self.known.add(n); return new

    def clear(self):
        try:
            while os.read(self.fd, 1 << 16): pass
        except BlockingIOError: pass

    def wait(self, seconds): return bool(select.select([self.fd], [], [], seconds)[0])
