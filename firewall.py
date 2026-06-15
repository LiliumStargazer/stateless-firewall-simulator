import ipaddress
from enum import Enum

from config import LAN_INTERFACES, LLM_SUBNET, WAN_INTERFACES, WHITELIST
from packet import Direction, Packet


class Evaluation(Enum):
    ACCEPT = "ACCEPT"
    DROP = "DROP"


def check_direction(packet: Packet) -> Direction:
    if packet.in_iface in LAN_INTERFACES and packet.out_iface in WAN_INTERFACES:
        return Direction.OUTBOUND
    if packet.in_iface in WAN_INTERFACES and packet.out_iface in LAN_INTERFACES:
        return Direction.INBOUND
    return Direction.UNKNOWN


def check_whitelist(packet: Packet) -> bool:
    return packet.src_ip in WHITELIST


def check_subnet(packet: Packet) -> bool:
    ip = ipaddress.ip_address(packet.dst_ip)
    return any(ip in ipaddress.ip_network(subnet) for subnet in LLM_SUBNET)


# ACCEPT se in_iface = lan0, out_iface = wan0, dst IP ∈ LLM_SUBNET, SYN=1, ACK=0
# ACCEPT se in_iface = lan0, out_iface = wan0, dst IP ∈ LLM_SUBNET, SYN=0, ACK=1
# ACCEPT se in_iface = lan0, out_iface = wan0, dst IP ∈ LLM_SUBNET, SYN=0, ACK=0
# DROP   se in_iface = lan0, out_iface = wan0, SYN=1, ACK=1
# SYN-ACK anomalo da host interno
# DROP   in tutti gli altri casi // destinazione non appartiene a LLM_SUBNET


def evaluate_outbound(packet: Packet) -> Evaluation:
    if not check_subnet(packet):
        return Evaluation.DROP
    if packet.syn == 1 and packet.ack == 1:
        return Evaluation.DROP
    return Evaluation.ACCEPT


# ACCEPT se in_iface = wan0, out_iface = lan0, src IP ∈ WHITELIST, SYN=1, ACK=1
# ACCEPT se in_iface = wan0, out_iface = lan0, src IP ∈ WHITELIST, SYN=0, ACK=1
# I pacchetti con ACK=1 vengono accettati anche se il firewall non può verificare
# che siano risposta a una connessione iniziata dal client. Se non lo sono,
# sarà l'OS del client a scartarli (nessuna connessione TCP corrispondente).
# DROP se in_iface = wan0, out_iface = lan0, SYN=1, ACK=0
# # tentativo di connessione iniziata dall'esterno
# DROP se in_iface = wan0, out_iface = lan0, SYN=0, ACK=0
# non compatibile con traffico di risposta
# DROP in tutti gli altri casi                              # src IP ∉ WHITELIST


def evaluate_inbound(packet: Packet) -> Evaluation:
    if not check_whitelist(packet):
        return Evaluation.DROP
    if (packet.syn == 1 and packet.ack == 0) or (packet.syn == 0 and packet.ack == 0):
        return Evaluation.DROP
    return Evaluation.ACCEPT


def evaluate_packet(packet: Packet) -> Evaluation:
    direction = check_direction(packet)
    if direction == Direction.OUTBOUND:
        return evaluate_outbound(packet)
    if direction == Direction.INBOUND:
        return evaluate_inbound(packet)
    return Evaluation.DROP
