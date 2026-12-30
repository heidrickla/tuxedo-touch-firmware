#!/usr/bin/env python3
"""Optional offline check against the actual stock ARM instructions.

Supply the locally extracted V5.3.21.0 /tuxedo ELF, never a panel or network
address. Requires pyelftools and unicorn in an isolated Python environment.
No vendor instruction bytes or firmware are included in this repository.
"""
import argparse
import ctypes
import hashlib
import importlib.util
from pathlib import Path
import struct
import xml.etree.ElementTree as ET

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

STOCK_SHA256 = "9a32363c50526ea10c06586c5d2ef4a86bce6af1d506f9589f4e2a3dc4c76064"
SUNRISE = (0x6500C, 0x65048)
SUNSET = (0x6519C, 0x651D8)
FETCH = 0x40A50
STRTOL = 0x20224
DATA = 0xD0ED90
INPUT = 0x20000000
STACK = 0x20002000
RESULT = INPUT + 0x100
RETURN = 0x20003000


def load_proxy():
    spec = importlib.util.spec_from_file_location(
        "weather_proxy", Path(__file__).resolve().parents[1] / "weather-proxy.py")
    proxy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(proxy)
    return proxy


class StockSolarParser:
    def __init__(self, binary):
        if hashlib.sha256(binary.read_bytes()).hexdigest() != STOCK_SHA256:
            raise ValueError("Unknown stock ELF; inspect its parser before reusing these addresses")
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.uc.mem_map(0x20000, 0x1000)
        self.uc.mem_map(0x40000, 0x1000)
        self.uc.mem_map(0x64000, 0x2000)
        self.uc.mem_map(0xD0E000, 0x1000)
        self.uc.mem_map(INPUT, 0x4000)
        with binary.open("rb") as fh:
            elf = ELFFile(fh)
            section = elf.get_section_by_name(".text")
            code = section.data()
            base = section["sh_addr"]
            for start, size in ((0x40000, 0x1000), (0x64000, 0x2000)):
                self.uc.mem_write(start, code[start-base:start-base+size])
        # Resolve only the real decimal conversion call through host libc.
        # No Qt, operating system, application startup, or I/O is emulated.
        self.strtol = ctypes.CDLL(None).strtol
        self.strtol.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int]
        self.strtol.restype = ctypes.c_long
        self.uc.hook_add(UC_HOOK_CODE, self._strtol, begin=STRTOL, end=STRTOL)

    def _strtol(self, uc, address, size, user_data):
        assert uc.reg_read(UC_ARM_REG_R1) == 0
        assert uc.reg_read(UC_ARM_REG_R2) == 10
        assert uc.reg_read(UC_ARM_REG_R3) == 0
        p = uc.reg_read(UC_ARM_REG_R0)
        assert INPUT <= p < INPUT + 0x20
        raw = bytes(uc.mem_read(p, 32)).split(b"\0", 1)[0]
        uc.reg_write(UC_ARM_REG_R0, self.strtol(raw, None, 10) & 0xFFFFFFFF)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    def pair(self, sunrise, sunset):
        for value, (start, stop) in zip((sunrise, sunset), (SUNRISE, SUNSET)):
            self.uc.mem_write(INPUT, value.encode("ascii") + b"\0" * 32)
            self.uc.reg_write(UC_ARM_REG_R4, INPUT)
            self.uc.reg_write(UC_ARM_REG_SP, STACK)
            self.uc.emu_start(start, stop, count=100)
            assert self.uc.reg_read(UC_ARM_REG_PC) == stop
        # Run the actual fetch_today_sun_time() consumer, which adds 12 to
        # sunset's parsed hour. This is stronger than testing the XML labels.
        self.uc.reg_write(UC_ARM_REG_R0, RESULT)
        self.uc.reg_write(UC_ARM_REG_LR, RETURN)
        self.uc.reg_write(UC_ARM_REG_SP, STACK)
        self.uc.emu_start(FETCH, RETURN, count=100)
        assert self.uc.reg_read(UC_ARM_REG_PC) == RETURN
        return struct.unpack("<4I", self.uc.mem_read(RESULT, 16))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("binary", type=Path)
    args = p.parse_args()
    parser = StockSolarParser(args.binary)
    proxy = load_proxy()
    # Establish a negative control and normal baseline using real instructions.
    assert parser.pair("7:24 AM", "5:31 PM") == (7, 24, 17, 31)
    assert parser.pair("10:37 AM", "11:42 PM") == (10, 0, 23, 0)
    print("Negative control: conventional two-digit colon times lose minutes")
    count = 0
    for hour in range(12):
        for minute in range(60):
            payload = {"daily": [{"date": "2026-12-30",
                                  "sunrise": f"2026-12-30T{hour:02d}:{minute:02d}",
                                  "sunset": f"2026-12-30T{hour+12:02d}:{minute:02d}"}]}
            day = ET.fromstring(proxy.build_sun_xml(payload)).find("day")
            actual = parser.pair(day.findtext("sunrise"), day.findtext("sunset"))
            expected = (hour, minute, hour + 12, minute)
            if actual != expected:
                raise AssertionError((actual, expected))
            count += 1
    print(f"PASS: {count} XML sunrise/sunset pairs, {count * 2} individual times, "
          "parsed and returned by the stock ARM numeric routines")


if __name__ == "__main__":
    main()
