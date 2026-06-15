import customtkinter as ctk

from config import LAN_INTERFACES, LLM_SUBNET, WAN_INTERFACES, WHITELIST
from firewall import Evaluation, evaluate_packet
from packet import Packet

ctk.set_appearance_mode("System")
ctk.set_default_color_theme("blue")

app = ctk.CTk()
app.title("Stateless Firewall Simulator")
app.geometry("500x520")
app.resizable(False, False)

frame = ctk.CTkFrame(app)
frame.pack(padx=20, pady=20, fill="both", expand=True)

# src_ip
ctk.CTkLabel(frame, text=f"src IP  (whitelist: {', '.join(sorted(WHITELIST))})").grid(
    row=0, column=0, columnspan=2, sticky="w", padx=10, pady=5
)
entry_src_ip = ctk.CTkEntry(frame, placeholder_text="es. 203.0.113.5", width=340)
entry_src_ip.grid(row=1, column=0, columnspan=2, padx=10, pady=(0, 10))

# dst_ip
ctk.CTkLabel(frame, text=f"dst IP  (subnet: {', '.join(sorted(LLM_SUBNET))})").grid(
    row=2, column=0, columnspan=2, sticky="w", padx=10, pady=5
)
entry_dst_ip = ctk.CTkEntry(frame, placeholder_text="es. 203.0.113.10", width=340)
entry_dst_ip.grid(row=3, column=0, columnspan=2, padx=10, pady=(0, 10))

# in_iface
ctk.CTkLabel(frame, text="in_iface").grid(row=4, column=0, sticky="w", padx=10, pady=5)
combo_in = ctk.CTkComboBox(frame, values=sorted(LAN_INTERFACES | WAN_INTERFACES), width=160)
combo_in.set(sorted(LAN_INTERFACES)[0])
combo_in.grid(row=5, column=0, padx=10, pady=(0, 10))

# out_iface
ctk.CTkLabel(frame, text="out_iface").grid(row=4, column=1, sticky="w", padx=10, pady=5)
combo_out = ctk.CTkComboBox(frame, values=sorted(LAN_INTERFACES | WAN_INTERFACES), width=160)
combo_out.set(sorted(WAN_INTERFACES)[0])
combo_out.grid(row=5, column=1, padx=10, pady=(0, 10))

# SYN
ctk.CTkLabel(frame, text="SYN").grid(row=6, column=0, sticky="w", padx=10, pady=5)
switch_syn = ctk.CTkSwitch(frame, text="")
switch_syn.grid(row=7, column=0, padx=10, pady=(0, 10))

# ACK
ctk.CTkLabel(frame, text="ACK").grid(row=6, column=1, sticky="w", padx=10, pady=5)
switch_ack = ctk.CTkSwitch(frame, text="")
switch_ack.grid(row=7, column=1, padx=10, pady=(0, 10))

# risultato
result_label = ctk.CTkLabel(frame, text="", font=ctk.CTkFont(size=20, weight="bold"))
result_label.grid(row=9, column=0, columnspan=2, pady=(10, 0))

detail_label = ctk.CTkLabel(frame, text="", font=ctk.CTkFont(size=13), text_color="gray")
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


btn = ctk.CTkButton(frame, text="Valuta pacchetto", command=on_evaluate, width=200)
btn.grid(row=8, column=0, columnspan=2, pady=15)

app.mainloop()
