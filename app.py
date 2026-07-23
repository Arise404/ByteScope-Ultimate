#!/usr/bin/env python3
"""ByteScope Ultimate v5 graphical interface."""

from __future__ import annotations

import json
import math
import threading
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from engine import analyze
from reporting import export_json, export_pdf, export_text

APP_NAME = "ByteScope Ultimate"
VERSION = "5.0"
CONFIG_FILE = Path.home() / ".bytescope_config.json"

BG = "#07111f"; PANEL = "#0e1a2b"; CARD = "#14243a"; INPUT = "#020817"
TEXT = "#edf4ff"; MUTED = "#91a6bd"; GREEN = "#26d07c"; GREEN_DARK = "#147a4d"
YELLOW = "#f5b942"; RED = "#ff5d67"; BLUE = "#4cc9f0"; BORDER = "#29415f"


class Gauge(tk.Canvas):
    def __init__(self, parent):
        super().__init__(parent, width=210, height=132, bg=CARD, highlightthickness=0)
        self.draw(0)
    def draw(self, score):
        self.delete("all")
        for start, color in ((180, GREEN), (120, YELLOW), (60, RED)):
            self.create_arc(20, 15, 190, 185, start=start, extent=-60,
                            style="arc", width=15, outline=color)
        angle = 180 - score * 18
        cx, cy = 105, 103
        ex = cx + 62 * math.cos(math.radians(angle))
        ey = cy - 62 * math.sin(math.radians(angle))
        self.create_line(cx, cy, ex, ey, fill=TEXT, width=4, arrow="last")
        self.create_oval(cx-6, cy-6, cx+6, cy+6, fill=TEXT, outline=TEXT)
        self.create_text(105, 120, text=f"{score}/10", fill=TEXT,
                         font=("Arial", 16, "bold"))


class App:
    def __init__(self, root):
        self.root = root
        root.title(f"{APP_NAME} v{VERSION}")
        root.geometry("1320x860")
        root.minsize(1080, 720)
        root.configure(bg=BG)

        self.config = self.load_config()
        self.file_var = tk.StringVar()
        self.status_var = tk.StringVar(value="SYSTEM READY • Select a file")
        self.type_var = tk.StringVar(value="Not analyzed")
        self.entropy_var = tk.StringVar(value="0.000")
        self.ioc_var = tk.StringVar(value="0")
        self.verdict_var = tk.StringVar(value="PENDING")
        self.last_result = None

        self.styles()
        self.build()

    def load_config(self):
        try:
            return json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        except Exception:
            return {"virustotal_api_key": "", "rules_dir": str(Path(__file__).parent / "rules")}

    def save_config(self):
        CONFIG_FILE.write_text(json.dumps(self.config, indent=2), encoding="utf-8")

    def styles(self):
        s = ttk.Style()
        try: s.theme_use("clam")
        except tk.TclError: pass
        s.configure("App.TFrame", background=BG)
        s.configure("Panel.TFrame", background=PANEL)
        s.configure("Card.TFrame", background=CARD)
        s.configure("Title.TLabel", background=BG, foreground=TEXT, font=("Arial", 25, "bold"))
        s.configure("Subtitle.TLabel", background=BG, foreground=GREEN, font=("DejaVu Sans Mono", 10))
        s.configure("Muted.TLabel", background=BG, foreground=MUTED, font=("Arial", 9))
        s.configure("PanelTitle.TLabel", background=PANEL, foreground=TEXT, font=("Arial", 11, "bold"))
        s.configure("PanelMuted.TLabel", background=PANEL, foreground=MUTED, font=("Arial", 9))
        s.configure("CardTitle.TLabel", background=CARD, foreground=MUTED, font=("Arial", 8, "bold"))
        s.configure("CardValue.TLabel", background=CARD, foreground=TEXT, font=("Arial", 15, "bold"))
        s.configure("Primary.TButton", background=GREEN_DARK, foreground="white",
                    padding=(15,10), font=("Arial",10,"bold"), borderwidth=0)
        s.map("Primary.TButton", background=[("active", GREEN), ("disabled", BORDER)])
        s.configure("Secondary.TButton", background=CARD, foreground=TEXT,
                    padding=(12,9), font=("Arial",9,"bold"), borderwidth=0)
        s.map("Secondary.TButton", background=[("active", BORDER)])
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", background=PANEL, foreground=MUTED,
                    padding=(14,9), font=("Arial",9,"bold"))
        s.map("TNotebook.Tab", background=[("selected", INPUT)],
              foreground=[("selected", GREEN)])
        s.configure("Treeview", background=INPUT, fieldbackground=INPUT,
                    foreground=TEXT, rowheight=28, borderwidth=0,
                    font=("DejaVu Sans Mono",9))
        s.configure("Treeview.Heading", background=PANEL, foreground=GREEN,
                    font=("Arial",9,"bold"), borderwidth=0)
        s.configure("Scan.Horizontal.TProgressbar", troughcolor=CARD,
                    background=GREEN, borderwidth=0, thickness=6)

    def build(self):
        main = ttk.Frame(self.root, style="App.TFrame", padding=22)
        main.pack(fill="both", expand=True)

        header = ttk.Frame(main, style="App.TFrame"); header.pack(fill="x", pady=(0,14))
        left = ttk.Frame(header, style="App.TFrame"); left.pack(side="left")
        ttk.Label(left, text="ByteScope Ultimate", style="Title.TLabel").pack(anchor="w")
        ttk.Label(left, text="// advanced static malware intelligence platform",
                  style="Subtitle.TLabel").pack(anchor="w", pady=(2,0))
        right = ttk.Frame(header, style="App.TFrame"); right.pack(side="right", anchor="n")
        ttk.Label(right, text=f"VERSION {VERSION}", style="Muted.TLabel").pack(anchor="e")
        ttk.Label(right, text="AUTHOR • FAIZ ALI", style="Subtitle.TLabel").pack(anchor="e", pady=(4,0))

        panel = ttk.Frame(main, style="Panel.TFrame", padding=16); panel.pack(fill="x", pady=(0,14))
        ttk.Label(panel, text="ANALYSIS TARGET", style="PanelTitle.TLabel").grid(row=0,column=0,columnspan=5,sticky="w")
        ttk.Label(panel, text="YARA • VirusTotal hash reputation • PE imports • packers • signatures • IOC and MITRE mapping",
                  style="PanelMuted.TLabel").grid(row=1,column=0,columnspan=5,sticky="w",pady=(3,10))
        self.entry = tk.Entry(panel, textvariable=self.file_var, bg=INPUT, fg=TEXT,
                              insertbackground=TEXT, relief="flat", highlightthickness=1,
                              highlightbackground=BORDER, highlightcolor=GREEN,
                              font=("DejaVu Sans Mono",9))
        self.entry.grid(row=2,column=0,sticky="ew",ipady=10)
        ttk.Button(panel,text="Browse",style="Secondary.TButton",command=self.browse).grid(row=2,column=1,padx=(10,0))
        self.scan_button = ttk.Button(panel,text="Run Advanced Scan",style="Primary.TButton",command=self.start)
        self.scan_button.grid(row=2,column=2,padx=(10,0))
        ttk.Button(panel,text="Settings",style="Secondary.TButton",command=self.settings).grid(row=2,column=3,padx=(10,0))
        ttk.Button(panel,text="Clear",style="Secondary.TButton",command=self.clear).grid(row=2,column=4,padx=(10,0))
        self.progress = ttk.Progressbar(panel,mode="indeterminate",style="Scan.Horizontal.TProgressbar")
        self.progress.grid(row=3,column=0,columnspan=5,sticky="ew",pady=(12,0))
        panel.columnconfigure(0,weight=1)

        metrics = ttk.Frame(main,style="App.TFrame"); metrics.pack(fill="x",pady=(0,14))
        for title,var,pad in (
            ("DETECTED TYPE",self.type_var,(0,6)),("ENTROPY",self.entropy_var,6),
            ("IOC TYPES",self.ioc_var,6),("FINAL VERDICT",self.verdict_var,(6,0))
        ):
            card=ttk.Frame(metrics,style="Card.TFrame",padding=14)
            card.pack(side="left",fill="x",expand=True,padx=pad)
            ttk.Label(card,text=title,style="CardTitle.TLabel").pack(anchor="w")
            ttk.Label(card,textvariable=var,style="CardValue.TLabel").pack(anchor="w",pady=(7,0))

        work=ttk.Frame(main,style="App.TFrame"); work.pack(fill="both",expand=True)
        notebook_side=ttk.Frame(work,style="App.TFrame"); notebook_side.pack(side="left",fill="both",expand=True)
        self.nb=ttk.Notebook(notebook_side); self.nb.pack(fill="both",expand=True)

        self.summary=self.tree(" Executive Summary ","FIELD","VALUE",220,680)
        self.iocs=self.tree(" IOC Extraction ","IOC TYPE","VALUE",190,710)
        self.yara=self.tree(" YARA & Threat Intel ","SOURCE / RULE","RESULT",220,680)
        self.pe=self.tree(" PE Imports & Packers ","CATEGORY","DETAIL",220,680)
        self.mitre=self.tree(" MITRE ATT&CK ","TECHNIQUE","MAPPED EVIDENCE",220,680)
        self.archive=self.tree(" Archive Inspection ","MEMBER","RESULT",280,620)

        side=ttk.Frame(work,style="Card.TFrame",padding=14); side.pack(side="right",fill="y",padx=(14,0))
        ttk.Label(side,text="CONFIDENCE SCORE",style="CardTitle.TLabel").pack(anchor="w")
        self.gauge=Gauge(side); self.gauge.pack(pady=(8,8))
        self.badge=tk.Label(side,text="PENDING",bg=BORDER,fg=TEXT,font=("Arial",10,"bold"),padx=8,pady=7)
        self.badge.pack(fill="x",pady=(0,10))
        self.detail=tk.Text(side,width=31,height=14,bg=CARD,fg=TEXT,relief="flat",
                            wrap="word",font=("Arial",9),padx=4,pady=4)
        self.detail.insert("1.0","No scan performed.\n\nConfigure VirusTotal and YARA in Settings.")
        self.detail.configure(state="disabled"); self.detail.pack(fill="both",expand=True)
        ttk.Button(side,text="Export PDF",style="Primary.TButton",command=lambda:self.export("pdf")).pack(fill="x",pady=(12,6))
        ttk.Button(side,text="Export JSON",style="Secondary.TButton",command=lambda:self.export("json")).pack(fill="x",pady=3)
        ttk.Button(side,text="Export Text",style="Secondary.TButton",command=lambda:self.export("txt")).pack(fill="x",pady=3)

        footer=ttk.Frame(main,style="App.TFrame"); footer.pack(fill="x",pady=(12,0))
        ttk.Label(footer,textvariable=self.status_var,style="Muted.TLabel").pack(side="left")
        ttk.Label(footer,text="Static • Read-only • No file upload",style="Muted.TLabel").pack(side="right")

    def tree(self,title,h1,h2,w1,w2):
        tab=ttk.Frame(self.nb,style="Panel.TFrame",padding=12); self.nb.add(tab,text=title)
        tree=ttk.Treeview(tab,columns=("a","b"),show="headings")
        tree.heading("a",text=h1); tree.heading("b",text=h2)
        tree.column("a",width=w1,anchor="w"); tree.column("b",width=w2,anchor="w")
        tree.tag_configure("high",foreground=RED); tree.tag_configure("warn",foreground=YELLOW)
        tree.tag_configure("good",foreground=GREEN)
        scroll=ttk.Scrollbar(tab,orient="vertical",command=tree.yview)
        tree.configure(yscrollcommand=scroll.set); tree.pack(side="left",fill="both",expand=True); scroll.pack(side="right",fill="y")
        return tree

    def browse(self):
        path=filedialog.askopenfilename(title="Select file")
        if path: self.file_var.set(path)

    def settings(self):
        win=tk.Toplevel(self.root); win.title("ByteScope Settings"); win.geometry("650x270"); win.configure(bg=PANEL); win.transient(self.root); win.grab_set()
        tk.Label(win,text="VirusTotal API Key",bg=PANEL,fg=TEXT,font=("Arial",11,"bold")).pack(anchor="w",padx=20,pady=(20,5))
        api=tk.Entry(win,bg=INPUT,fg=TEXT,insertbackground=TEXT,show="*",relief="flat",font=("DejaVu Sans Mono",9))
        api.insert(0,self.config.get("virustotal_api_key","")); api.pack(fill="x",padx=20,ipady=8)
        tk.Label(win,text="YARA Rules Folder",bg=PANEL,fg=TEXT,font=("Arial",11,"bold")).pack(anchor="w",padx=20,pady=(15,5))
        row=tk.Frame(win,bg=PANEL); row.pack(fill="x",padx=20)
        rules=tk.Entry(row,bg=INPUT,fg=TEXT,insertbackground=TEXT,relief="flat",font=("DejaVu Sans Mono",9))
        rules.insert(0,self.config.get("rules_dir","")); rules.pack(side="left",fill="x",expand=True,ipady=8)
        def choose():
            selected=filedialog.askdirectory()
            if selected: rules.delete(0,"end"); rules.insert(0,selected)
        tk.Button(row,text="Browse",command=choose,bg=CARD,fg=TEXT,relief="flat",padx=12,pady=7).pack(side="right",padx=(8,0))
        def save():
            self.config={"virustotal_api_key":api.get().strip(),"rules_dir":rules.get().strip()}
            self.save_config(); win.destroy(); self.status_var.set("SETTINGS SAVED")
        tk.Button(win,text="Save Settings",command=save,bg=GREEN_DARK,fg="white",relief="flat",
                  font=("Arial",10,"bold"),padx=18,pady=9).pack(side="right",padx=20,pady=20)

    def clear(self):
        for tree in (self.summary,self.iocs,self.yara,self.pe,self.mitre,self.archive):
            tree.delete(*tree.get_children())
        self.last_result=None; self.type_var.set("Not analyzed"); self.entropy_var.set("0.000")
        self.ioc_var.set("0"); self.verdict_var.set("PENDING"); self.gauge.draw(0)
        self.badge.configure(text="PENDING",bg=BORDER,fg=TEXT)
        self.set_detail("No scan performed.\n\nConfigure VirusTotal and YARA in Settings.")

    def start(self):
        raw=self.file_var.get().strip()
        if not raw: messagebox.showerror("No file","Select a file first."); return
        self.clear(); self.file_var.set(raw); self.scan_button.configure(state="disabled")
        self.progress.start(10); self.status_var.set("ADVANCED SCAN RUNNING • Static analysis and reputation lookup")
        threading.Thread(target=self.worker,args=(Path(raw),),daemon=True).start()

    def worker(self,path):
        try:
            rules=Path(self.config.get("rules_dir","")) if self.config.get("rules_dir") else None
            result=analyze(path,self.config.get("virustotal_api_key",""),rules)
            self.root.after(0,self.display,result)
        except Exception as error:
            self.root.after(0,self.failed,str(error))

    def failed(self,error):
        self.progress.stop(); self.scan_button.configure(state="normal"); self.status_var.set("SCAN FAILED")
        messagebox.showerror("Scan Error",error)

    def display(self,r):
        self.last_result=r; risk=r["risk"]; f=r["file"]
        self.type_var.set(f["detected_type"][:25]); self.entropy_var.set(f'{r["entropy"]["value"]:.3f}')
        self.ioc_var.set(str(len(r["iocs"]))); self.verdict_var.set(risk["verdict"]); self.gauge.draw(risk["score"])
        color={"high":RED,"medium":YELLOW,"low":GREEN}.get(risk["level"],BORDER)
        fg=INPUT if risk["level"] in ("medium","low") else "white"
        self.badge.configure(text=risk["verdict"],bg=color,fg=fg)
        rows=[
            ("File",f["name"],""),("Path",f["path"],""),("Size",f["size_human"],""),
            ("Detected Type",f["detected_type"],""),("Extension Mismatch",f["extension_mismatch"],"warn" if f["extension_mismatch"] else ""),
            ("MD5",r["hashes"]["md5"],""),("SHA-1",r["hashes"]["sha1"],""),("SHA-256",r["hashes"]["sha256"],""),
            ("Entropy",f'{r["entropy"]["value"]} / 8.0',""),
            ("Risk Score",f'{risk["score"]}/10',""),("Verdict",risk["verdict"],risk["level"]),
            ("Assessment",risk["detail"],risk["level"]),("Disclaimer",risk["disclaimer"],"warn")]
        for a,b,t in rows:self.summary.insert("","end",values=(a,b),tags=(t,) if t else ())

        for category,items in r["iocs"].items():
            for item in items:self.iocs.insert("","end",values=(category,item))
        if not r["iocs"]:self.iocs.insert("","end",values=("None","No IOCs extracted"))

        for match in r["yara"]["matches"]:
            self.yara.insert("","end",values=(f'YARA: {match["rule"]}',f'{match["source"]} | tags={match["tags"]}'),tags=("high",))
        for error in r["yara"]["errors"]:self.yara.insert("","end",values=("YARA Status",error),tags=("warn",))
        vt=r["virustotal"]
        if vt.get("found"):
            detail=f'Malicious={vt.get("malicious",0)}, Suspicious={vt.get("suspicious",0)}, Undetected={vt.get("undetected",0)}, Label={vt.get("popular_threat_name")}'
            self.yara.insert("","end",values=("VirusTotal Hash Reputation",detail),tags=("high" if vt.get("malicious",0) else "good",))
        else:self.yara.insert("","end",values=("VirusTotal",vt.get("message","Not configured")),tags=("warn",))

        pe=r.get("pe_analysis")
        if pe:
            if pe.get("error"):self.pe.insert("","end",values=("PE Error",pe["error"]),tags=("warn",))
            for packer in pe.get("packer_matches",[]):self.pe.insert("","end",values=("Packer / Protector",packer),tags=("high",))
            for section in pe.get("sections",[]):
                tag="warn" if section.get("suspicious") else ""
                self.pe.insert("","end",values=(f'Section {section["name"]}',f'Entropy={section["entropy"]}, Raw={section["raw_size"]}, Virtual={section["virtual_size"]}'),tags=(tag,) if tag else ())
            for imp in pe.get("suspicious_imports",[]):
                self.pe.insert("","end",values=(f'{imp["library"]}!{imp["function"]}',imp["reason"]),tags=("high",))
            sig=r.get("digital_signature")
            if sig:self.pe.insert("","end",values=("Digital Signature",f'Available={sig["available"]}, Signed={sig["signed"]}, Verified={sig["verified"]}'),tags=("good" if sig.get("verified") else "warn",))
        else:self.pe.insert("","end",values=("PE Analysis","Not a Windows PE file"))

        for m in r["mitre_attack"]:self.mitre.insert("","end",values=(f'{m["technique_id"]} — {m["technique_name"]}',m["evidence"]),tags=("warn",))
        if not r["mitre_attack"]:self.mitre.insert("","end",values=("None","No heuristic ATT&CK mappings"))

        archive=r.get("archive_analysis")
        if archive:
            for member in archive["members"]:
                tag="high" if "EICAR" in member["status"] else ("warn" if member["status"]!="Scanned" else "")
                self.archive.insert("","end",values=(member["name"],f'{member["status"]} | size={member["size"]} | entropy={member.get("entropy","n/a")}'),tags=(tag,) if tag else ())
        else:self.archive.insert("","end",values=("Not an archive","Archive inspection not required"))

        reasons="\n".join(f"• {x}" for x in risk["reasons"])
        self.set_detail(f'{risk["verdict"]}\n\n{risk["detail"]}\n\nDETECTION BASIS\n{reasons}\n\n{risk["disclaimer"]}')
        self.progress.stop(); self.scan_button.configure(state="normal")
        self.status_var.set(f'SCAN COMPLETE • {risk["verdict"]} • {risk["score"]}/10')

    def set_detail(self,text):
        self.detail.configure(state="normal"); self.detail.delete("1.0","end"); self.detail.insert("1.0",text); self.detail.configure(state="disabled")

    def export(self,kind):
        if not self.last_result:messagebox.showinfo("No result","Run a scan first.");return
        ext={"pdf":".pdf","json":".json","txt":".txt"}[kind]
        out=filedialog.asksaveasfilename(defaultextension=ext,initialfile=f'bytescope_{datetime.now():%Y%m%d_%H%M%S}{ext}')
        if not out:return
        try:
            if kind=="pdf":export_pdf(Path(out),self.last_result)
            elif kind=="json":export_json(Path(out),self.last_result)
            else:export_text(Path(out),self.last_result)
            messagebox.showinfo("Exported",f"Saved:\n{out}")
        except Exception as error:messagebox.showerror("Export Error",str(error))


def main():
    root=tk.Tk(); App(root); root.mainloop()
if __name__=="__main__":main()
