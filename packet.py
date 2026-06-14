from dataclasses import dataclass
from enum import Enum


class Direction(Enum):
    OUTBOUND = 1  # Client → LLM
    INBOUND = 0   # LLM → Client
    UNKNOWN = -1

@dataclass
class Packet:
    src_ip: str
    dst_ip: str
    in_iface: str
    out_iface: str
    syn: bool
    ack: bool
