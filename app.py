import customtkinter as ctk

from config import LAN_INTERFACES, LLM_SUBNET, WAN_INTERFACES, WHITELIST
from config_manager import (
    add_to_llm_subnet,
    add_to_whitelist,
    get_config_list,
    is_valid_ip,
    is_valid_subnet,
    remove_from_llm_subnet,
    remove_from_whitelist,
)
from firewall import Evaluation, evaluate_packet
from packet import Packet

ctk.set_appearance_mode("System")
ctk.set_default_color_theme("blue")

app = ctk.CTk()
app.title("Stateless Firewall Simulator")
app.geometry("500x700")
app.resizable(False, False)

# --- pannello di riferimento config ---
ref_frame = ctk.CTkFrame(app)
ref_frame.pack(padx=20, pady=(20, 0), fill="x")
ref_frame.grid_columnconfigure(0, weight=1)
ref_frame.grid_columnconfigure(1, weight=1)

# WHITELIST
ctk.CTkLabel(
    ref_frame,
    text="WHITELIST (src IP inbound)",
    font=ctk.CTkFont(weight="bold"),
).grid(row=0, column=0, sticky="w", padx=10, pady=(8, 2))
whitelist_box = ctk.CTkTextbox(ref_frame, width=200, height=60)
whitelist_box.insert("end", "\n".join(sorted(WHITELIST)))
whitelist_box.configure(state="disabled")
whitelist_box.grid(row=1, column=0, padx=10, pady=(0, 4), sticky="ew")

entry_whitelist = ctk.CTkEntry(ref_frame, placeholder_text="es. 10.0.0.1")
entry_whitelist.grid(row=2, column=0, sticky="ew", padx=10, pady=(0, 4))

label_whitelist_msg = ctk.CTkLabel(ref_frame, text="", font=ctk.CTkFont(size=11))
label_whitelist_msg.grid(row=3, column=0, sticky="w", padx=10)

btn_frame_wl = ctk.CTkFrame(ref_frame, fg_color="transparent")
btn_frame_wl.grid(row=4, column=0, padx=10, pady=(2, 10), sticky="ew")
btn_frame_wl.grid_columnconfigure(0, weight=1)
btn_frame_wl.grid_columnconfigure(1, weight=1)


def refresh_whitelist_box() -> None:
    whitelist_box.configure(state="normal")
    whitelist_box.delete("1.0", "end")
    whitelist_box.insert("end", "\n".join(sorted(get_config_list("whitelist"))))
    whitelist_box.configure(state="disabled")


def on_add_whitelist() -> None:
    ip = entry_whitelist.get().strip()
    if not is_valid_ip(ip):
        label_whitelist_msg.configure(text="IP non valido", text_color="red")
        return
    add_to_whitelist(ip)
    entry_whitelist.delete(0, "end")
    label_whitelist_msg.configure(text=f"{ip} aggiunto ✅", text_color="green")
    refresh_whitelist_box()


def on_remove_whitelist() -> None:
    ip = entry_whitelist.get().strip()
    if not is_valid_ip(ip):
        label_whitelist_msg.configure(text="IP non valido", text_color="red")
        return
    remove_from_whitelist(ip)
    entry_whitelist.delete(0, "end")
    label_whitelist_msg.configure(text=f"{ip} eliminato ✅", text_color="green")
    refresh_whitelist_box()


ctk.CTkButton(btn_frame_wl, text="Aggiungi", command=on_add_whitelist).grid(
    row=0, column=0, padx=(0, 4), sticky="ew"
)
ctk.CTkButton(
    btn_frame_wl, text="Elimina", command=on_remove_whitelist, fg_color="gray"
).grid(row=0, column=1, sticky="ew")

# LLM_SUBNET
ctk.CTkLabel(
    ref_frame,
    text="LLM_SUBNET (dst IP outbound)",
    font=ctk.CTkFont(weight="bold"),
).grid(row=0, column=1, sticky="w", padx=10, pady=(8, 2))
subnet_box = ctk.CTkTextbox(ref_frame, width=200, height=60)
subnet_box.insert("end", "\n".join(sorted(LLM_SUBNET)))
subnet_box.configure(state="disabled")
subnet_box.grid(row=1, column=1, padx=10, pady=(0, 4), sticky="ew")

entry_subnet = ctk.CTkEntry(ref_frame, placeholder_text="es. 10.0.0.0/24")
entry_subnet.grid(row=2, column=1, sticky="ew", padx=10, pady=(0, 4))

label_subnet_msg = ctk.CTkLabel(ref_frame, text="", font=ctk.CTkFont(size=11))
label_subnet_msg.grid(row=3, column=1, sticky="w", padx=10)

btn_frame_sn = ctk.CTkFrame(ref_frame, fg_color="transparent")
btn_frame_sn.grid(row=4, column=1, padx=10, pady=(2, 10), sticky="ew")
btn_frame_sn.grid_columnconfigure(0, weight=1)
btn_frame_sn.grid_columnconfigure(1, weight=1)


def refresh_subnet_box() -> None:
    subnet_box.configure(state="normal")
    subnet_box.delete("1.0", "end")
    subnet_box.insert("end", "\n".join(sorted(get_config_list("llm_subnet"))))
    subnet_box.configure(state="disabled")


def on_add_subnet() -> None:
    subnet = entry_subnet.get().strip()
    if not is_valid_subnet(subnet):
        label_subnet_msg.configure(text="Subnet non valida", text_color="red")
        return
    add_to_llm_subnet(subnet)
    entry_subnet.delete(0, "end")
    label_subnet_msg.configure(text=f"{subnet} aggiunta ✅", text_color="green")
    refresh_subnet_box()


def on_remove_subnet() -> None:
    subnet = entry_subnet.get().strip()
    if not is_valid_subnet(subnet):
        label_subnet_msg.configure(text="Subnet non valida", text_color="red")
        return
    remove_from_llm_subnet(subnet)
    entry_subnet.delete(0, "end")
    label_subnet_msg.configure(text=f"{subnet} eliminata ✅", text_color="green")
    refresh_subnet_box()


ctk.CTkButton(btn_frame_sn, text="Aggiungi", command=on_add_subnet).grid(
    row=0, column=0, padx=(0, 4), sticky="ew"
)
ctk.CTkButton(
    btn_frame_sn, text="Elimina", command=on_remove_subnet, fg_color="gray"
).grid(row=0, column=1, sticky="ew")

# --- pannello principale ---
frame = ctk.CTkFrame(app)
frame.pack(padx=20, pady=10, fill="both", expand=True)
frame.grid_columnconfigure(0, weight=1)
frame.grid_columnconfigure(1, weight=1)

# src_ip
ctk.CTkLabel(frame, text="src IP").grid(
    row=0, column=0, columnspan=2, sticky="w", padx=10, pady=(10, 2)
)
entry_src_ip = ctk.CTkEntry(frame, placeholder_text="es. 192.168.1.4")
entry_src_ip.grid(row=1, column=0, columnspan=2, sticky="ew", padx=10, pady=(0, 10))

# dst_ip
ctk.CTkLabel(frame, text="dst IP").grid(
    row=2, column=0, columnspan=2, sticky="w", padx=10, pady=(5, 2)
)
entry_dst_ip = ctk.CTkEntry(frame, placeholder_text="es. 198.51.100.1")
entry_dst_ip.grid(row=3, column=0, columnspan=2, sticky="ew", padx=10, pady=(0, 10))

# in_iface / out_iface
ctk.CTkLabel(frame, text="in_iface").grid(
    row=4, column=0, sticky="w", padx=10, pady=(5, 2)
)
ctk.CTkLabel(frame, text="out_iface").grid(
    row=4, column=1, sticky="w", padx=10, pady=(5, 2)
)
combo_in = ctk.CTkComboBox(frame, values=sorted(LAN_INTERFACES | WAN_INTERFACES))
combo_in.set(sorted(LAN_INTERFACES)[0])
combo_in.grid(row=5, column=0, sticky="ew", padx=10, pady=(0, 10))
combo_out = ctk.CTkComboBox(frame, values=sorted(LAN_INTERFACES | WAN_INTERFACES))
combo_out.set(sorted(WAN_INTERFACES)[0])
combo_out.grid(row=5, column=1, sticky="ew", padx=10, pady=(0, 10))

# SYN / ACK
ctk.CTkLabel(frame, text="SYN").grid(row=6, column=0, sticky="w", padx=10, pady=(5, 2))
ctk.CTkLabel(frame, text="ACK").grid(row=6, column=1, sticky="w", padx=10, pady=(5, 2))
switch_syn = ctk.CTkSwitch(frame, text="")
switch_syn.grid(row=7, column=0, padx=10, pady=(0, 10))
switch_ack = ctk.CTkSwitch(frame, text="")
switch_ack.grid(row=7, column=1, padx=10, pady=(0, 10))

# bottone
btn = ctk.CTkButton(
    frame, text="Valuta pacchetto", command=lambda: on_evaluate(), width=200
)
btn.grid(row=8, column=0, columnspan=2, pady=15)

# risultato
result_label = ctk.CTkLabel(frame, text="", font=ctk.CTkFont(size=20, weight="bold"))
result_label.grid(row=9, column=0, columnspan=2, pady=(10, 0))

detail_label = ctk.CTkLabel(
    frame, text="", font=ctk.CTkFont(size=13), text_color="gray"
)
detail_label.grid(row=10, column=0, columnspan=2, pady=(2, 10))


def on_evaluate() -> None:
    src_ip = entry_src_ip.get().strip()
    dst_ip = entry_dst_ip.get().strip()
    in_iface = combo_in.get()
    out_iface = combo_out.get()
    syn: bool = bool(switch_syn.get())
    ack: bool = bool(switch_ack.get())

    if not src_ip or not dst_ip:
        result_label.configure(text="Compila tutti i campi", text_color="orange")
        detail_label.configure(text="")
        return

    try:
        packet = Packet(
            src_ip=src_ip,
            dst_ip=dst_ip,
            in_iface=in_iface,
            out_iface=out_iface,
            syn=syn,
            ack=ack,
        )
        result = evaluate_packet(packet)

        if result == Evaluation.ACCEPT:
            result_label.configure(text="✅  ACCEPT", text_color="green")
        else:
            result_label.configure(text="🚫  DROP", text_color="red")

        direction = f"{in_iface} → {out_iface}  |  SYN={int(syn)}, ACK={int(ack)}"
        detail_label.configure(text=direction)

    except ValueError as e:
        result_label.configure(text="Errore", text_color="orange")
        detail_label.configure(text=str(e))


app.mainloop()
