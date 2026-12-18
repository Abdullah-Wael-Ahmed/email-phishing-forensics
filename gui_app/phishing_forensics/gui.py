"""
Offline Desktop GUI for CET231 Project P07: Phishing Email Forensics (Team C3-T02).

Integrated read-only with the authoritative P07 repository (../samples, ../evidence,
../workbooks, ../iocs, ../controls) while remaining general for unseen viva test emails.

UI/UX & Safety Highlights:
- Enlarged high-legibility typography, maximized window, and live Zoom controls (A- / A+).
- Full horizontal (left <-> right) and vertical (up <-> down) scrollbars on both the main
  workspace viewport and every forensic table (with stretch=False columns).
- Strictly offline/static (TC-03): zero live links, zero attachment execution, zero disk writes
  during triage.
"""

from __future__ import annotations

import ctypes
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .exporter import (
    build_defanged_ioc_clipboard_text,
    export_reports_csv,
    export_reports_json,
)
from .models import EmailForensicReport, ProjectMetadata
from .parser import REPO_ROOT, analyze_eml_file

PALETTE = {
    "bg_app": "#EEF2F6",
    "bg_topbar": "#0F172A",
    "bg_subbar": "#1E293B",
    "fg_topbar": "#F8FAFC",
    "fg_sub": "#CBD5E1",
    "badge_safe_bg": "#064E3B",
    "badge_safe_fg": "#6EE7B7",
    "badge_safe_border": "#10B981",
    "card_bg": "#FFFFFF",
    "border": "#CBD5E1",
    "accent": "#2563EB",
    "accent_hover": "#1D4ED8",
    "text_main": "#0F172A",
    "text_muted": "#334155",
    "benign_bg": "#DCFCE7",
    "benign_fg": "#14532D",
    "suspicious_bg": "#FEF3C7",
    "suspicious_fg": "#78350F",
    "phishing_bg": "#FEE2E2",
    "phishing_fg": "#7F1D1D",
    "inconclusive_bg": "#F3E8FF",
    "inconclusive_fg": "#581C87",
    "info_bg": "#F8FAFC",
}


def _make_scrollable_treeview(
    parent: tk.Widget,
    columns: tuple[str, ...],
    height: int = 8,
    selectmode: str = "browse",
) -> tuple[ttk.Frame, ttk.Treeview]:
    """Create a Treeview with dedicated vertical and horizontal scrollbars."""
    container = ttk.Frame(parent)
    container.rowconfigure(0, weight=1)
    container.columnconfigure(0, weight=1)

    tree = ttk.Treeview(
        container,
        columns=columns,
        show="headings",
        height=height,
        selectmode=selectmode,
    )
    vscroll = ttk.Scrollbar(container, orient="vertical", command=tree.yview)
    hscroll = ttk.Scrollbar(container, orient="horizontal", command=tree.xview)
    tree.configure(yscrollcommand=vscroll.set, xscrollcommand=hscroll.set)

    tree.grid(row=0, column=0, sticky="nsew")
    vscroll.grid(row=0, column=1, sticky="ns")
    hscroll.grid(row=1, column=0, sticky="ew")
    return container, tree


class PhishingForensicsApp(tk.Tk):
    """Main Tkinter Desktop Application for CET231 P07 Static Phishing Email Forensics."""

    BASE_MIN_WORKSPACE_W = 1860
    BASE_MIN_WORKSPACE_H = 1080

    def __init__(self, initial_path: Path | None = None) -> None:
        super().__init__()
        self._enable_windows_dpi_awareness()

        self.title("P07 - Phishing Email Forensics | Team C3-T02 · Lab C3 (Offline Static Triage)")
        self.geometry("1520x940")
        self.minsize(960, 640)
        self.configure(bg=PALETTE["bg_app"])

        try:
            self.state("zoomed")
        except Exception:
            pass

        self.ui_scale: float = 1.15
        self.selected_target: Path | None = None
        self.reports: list[EmailForensicReport] = []
        self.current_index: int | None = None
        self._base_col_widths: list[tuple[ttk.Treeview, str, int]] = []
        self._scalable_tk_widgets: list[tuple[tk.Widget, str, int, str]] = []

        defaults = ProjectMetadata()
        self.project_title_var = tk.StringVar(value=defaults.project_code_title)
        self.team_code_var = tk.StringVar(value=defaults.team_code)
        self.lab_group_var = tk.StringVar(value=defaults.lab_group)
        self.final_due_str = defaults.final_submission_due
        self.viva_window_str = defaults.demo_and_viva_window

        self.style = ttk.Style(self)
        if "clam" in self.style.theme_names():
            self.style.theme_use("clam")

        self._build_top_control_bar()
        self._build_scrollable_main_viewport()
        self._build_status_bar()
        self._apply_ui_scale()
        self._bind_scroll_and_zoom_shortcuts()

        # Default authoritative corpus: ../samples (E01-E10) in email-phishing-forensics-main
        repo_samples = REPO_ROOT / "samples"
        if initial_path and initial_path.exists():
            self.selected_target = initial_path
            self.target_var.set(f"Active Target (Read-Only): {initial_path}")
            self.run_static_triage()
        elif repo_samples.is_dir() and any(repo_samples.glob("*.eml")):
            self.selected_target = repo_samples
            self.target_var.set(f"Authoritative Corpus (Read-Only): {repo_samples}")
            self.run_static_triage()

    @staticmethod
    def _enable_windows_dpi_awareness() -> None:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

    def _s(self, base_px: int) -> int:
        return max(9, int(round(base_px * self.ui_scale)))

    def _register_tk_font(self, widget: tk.Widget, family: str, base_size: int, weight: str = "") -> None:
        self._scalable_tk_widgets.append((widget, family, base_size, weight))

    def _register_col(
        self,
        tree: ttk.Treeview,
        col_id: str,
        base_width: int,
        anchor: str = "w",
        stretch: bool = False,
    ) -> None:
        tree.column(
            col_id,
            width=self._s(base_width),
            minwidth=max(55, self._s(base_width) // 2),
            anchor=anchor,
            stretch=stretch,
        )
        self._base_col_widths.append((tree, col_id, base_width))

    def _apply_ui_scale(self) -> None:
        f_body = self._s(12)
        f_small = self._s(11)
        f_bold = self._s(12)
        f_tab = self._s(13)
        f_heading = self._s(12)
        row_h = max(34, int(round(40 * self.ui_scale)))

        self.style.configure(".", font=("Segoe UI", f_body), foreground=PALETTE["text_main"])
        self.style.configure("TFrame", background=PALETTE["bg_app"])
        self.style.configure("Card.TFrame", background=PALETTE["card_bg"], relief="solid", borderwidth=1)
        self.style.configure("Card.TLabelframe", background=PALETTE["card_bg"], borderwidth=1, relief="solid")
        self.style.configure(
            "Card.TLabelframe.Label",
            background=PALETTE["card_bg"],
            foreground=PALETTE["text_main"],
            font=("Segoe UI", f_tab, "bold"),
        )
        self.style.configure("TLabel", background=PALETTE["bg_app"], foreground=PALETTE["text_main"], font=("Segoe UI", f_body))
        self.style.configure("Card.TLabel", background=PALETTE["card_bg"], foreground=PALETTE["text_main"], font=("Segoe UI", f_body))

        sb_width = max(18, int(round(20 * self.ui_scale)))
        self.style.configure("Horizontal.TScrollbar", width=sb_width, arrowsize=sb_width, background="#94A3B8", troughcolor="#CBD5E1")
        self.style.configure("Vertical.TScrollbar", width=sb_width, arrowsize=sb_width, background="#94A3B8", troughcolor="#CBD5E1")
        self.style.map("Horizontal.TScrollbar", background=[("active", "#64748B"), ("pressed", "#475569")])
        self.style.map("Vertical.TScrollbar", background=[("active", "#64748B"), ("pressed", "#475569")])

        self.style.configure("TNotebook", background=PALETTE["bg_app"], borderwidth=0)
        self.style.configure("TNotebook.Tab", font=("Segoe UI", f_tab, "bold"), padding=(20, 11), background="#CBD5E1", foreground="#1E293B")
        self.style.map("TNotebook.Tab", background=[("selected", PALETTE["card_bg"]), ("active", "#94A3B8")], foreground=[("selected", PALETTE["accent"])])

        self.style.configure("Primary.TButton", font=("Segoe UI", f_bold, "bold"), background=PALETTE["accent"], foreground="#FFFFFF", padding=(16, 9), borderwidth=0)
        self.style.map("Primary.TButton", background=[("active", PALETTE["accent_hover"]), ("disabled", "#94A3B8")])

        self.style.configure("TopBar.TButton", font=("Segoe UI", f_small, "bold"), background="#1E293B", foreground="#F8FAFC", padding=(13, 8), borderwidth=1)
        self.style.map("TopBar.TButton", background=[("active", "#334155")])

        self.style.configure("Action.TButton", font=("Segoe UI", f_small, "bold"), background="#E2E8F0", foreground="#0F172A", padding=(12, 7))
        self.style.map("Action.TButton", background=[("active", "#CBD5E1")])

        self.style.configure("Treeview", background="#FFFFFF", fieldbackground="#FFFFFF", foreground=PALETTE["text_main"], rowheight=row_h, font=("Segoe UI", f_body), borderwidth=1)
        self.style.configure("Treeview.Heading", background="#E2E8F0", foreground="#0F172A", font=("Segoe UI", f_heading, "bold"), padding=(10, 8))
        self.style.map("Treeview", background=[("selected", "#BFDBFE")], foreground=[("selected", "#1E3A8A")])

        bar_thick = max(18, int(round(20 * self.ui_scale)))
        self.style.configure("Rubric.Horizontal.TProgressbar", troughcolor="#E2E8F0", background=PALETTE["accent"], thickness=bar_thick)
        self.style.configure("Danger.Horizontal.TProgressbar", troughcolor="#E2E8F0", background="#DC2626", thickness=bar_thick)
        self.style.configure("Warn.Horizontal.TProgressbar", troughcolor="#E2E8F0", background="#D97706", thickness=bar_thick)
        self.style.configure("Clean.Horizontal.TProgressbar", troughcolor="#E2E8F0", background="#16A34A", thickness=bar_thick)

        for widget, family, base_sz, weight in self._scalable_tk_widgets:
            font_tuple = (family, self._s(base_sz), weight) if weight else (family, self._s(base_sz))
            try:
                widget.configure(font=font_tuple)
            except Exception:
                pass

        for tree, col_id, base_w in self._base_col_widths:
            try:
                tree.column(col_id, width=self._s(base_w))
            except Exception:
                pass

        self.zoom_label_var.set(f"{int(round(self.ui_scale * 100))}%")
        self._refresh_canvas_scrollregion()

    def adjust_zoom(self, delta: float) -> None:
        new_scale = round(min(1.65, max(0.85, self.ui_scale + delta)), 2)
        if new_scale != self.ui_scale:
            self.ui_scale = new_scale
            self._apply_ui_scale()
            self.status_var.set(
                f"UI Zoom set to {int(round(self.ui_scale * 100))}%. Use bottom/right scrollbars (or Shift + MouseWheel) to pan."
            )

    # =========================================================================
    # TOP CONTROL BAR
    # =========================================================================
    def _build_top_control_bar(self) -> None:
        topbar = tk.Frame(self, bg=PALETTE["bg_topbar"], padx=16, pady=12)
        topbar.pack(side="top", fill="x")

        row1 = tk.Frame(topbar, bg=PALETTE["bg_topbar"])
        row1.pack(side="top", fill="x", pady=(0, 10))

        title_lbl = tk.Label(row1, text="P07 - Phishing Email Forensics", bg=PALETTE["bg_topbar"], fg=PALETTE["fg_topbar"])
        title_lbl.pack(side="left")
        self._register_tk_font(title_lbl, "Segoe UI", 17, "bold")

        milestone_lbl = tk.Label(
            row1,
            text="  |  Final submission: Sat 19 Dec 2026 (23:59) · Demo & Viva: 20–26 Dec 2026",
            bg=PALETTE["bg_topbar"],
            fg="#93C5FD",
        )
        milestone_lbl.pack(side="left", padx=(6, 8))
        self._register_tk_font(milestone_lbl, "Segoe UI", 10, "bold")

        ttk.Button(row1, text="ℹ Info / Milestones", style="TopBar.TButton", command=self.show_proposal_alignment_info).pack(
            side="left", padx=(2, 6)
        )

        badge_frame = tk.Frame(row1, bg=PALETTE["badge_safe_border"], padx=2, pady=2)
        badge_frame.pack(side="right")
        self.safety_badge_lbl = tk.Label(
            badge_frame,
            text="  TC-03 · OFFLINE / STATIC ANALYSIS ONLY (No Live Links, No Execution)  ",
            bg=PALETTE["badge_safe_bg"],
            fg=PALETTE["badge_safe_fg"],
            padx=12,
            pady=6,
        )
        self.safety_badge_lbl.pack()
        self._register_tk_font(self.safety_badge_lbl, "Segoe UI", 11, "bold")

        row2 = tk.Frame(topbar, bg=PALETTE["bg_topbar"])
        row2.pack(side="top", fill="x")

        ttk.Button(row2, text="Select .eml File", style="TopBar.TButton", command=self.select_single_eml).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(row2, text="Select .eml Folder", style="TopBar.TButton", command=self.select_eml_folder).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(row2, text="Load E01–E10 Corpus", style="TopBar.TButton", command=self.load_official_corpus).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(row2, text="▶ Run Static Triage", style="Primary.TButton", command=self.run_static_triage).pack(
            side="left", padx=(4, 14)
        )

        zoom_box = tk.Frame(row2, bg=PALETTE["bg_subbar"], padx=6, pady=3)
        zoom_box.pack(side="left", padx=(0, 12))

        zoom_lbl_title = tk.Label(zoom_box, text="Zoom:", bg=PALETTE["bg_subbar"], fg="#E2E8F0")
        zoom_lbl_title.pack(side="left", padx=(4, 6))
        self._register_tk_font(zoom_lbl_title, "Segoe UI", 10, "bold")

        ttk.Button(zoom_box, text="A-", style="TopBar.TButton", command=lambda: self.adjust_zoom(-0.10)).pack(side="left", padx=2)
        self.zoom_label_var = tk.StringVar(value="115%")
        zoom_val_lbl = tk.Label(zoom_box, textvariable=self.zoom_label_var, bg=PALETTE["bg_subbar"], fg="#6EE7B7", width=5)
        zoom_val_lbl.pack(side="left", padx=4)
        self._register_tk_font(zoom_val_lbl, "Consolas", 11, "bold")
        ttk.Button(zoom_box, text="A+", style="TopBar.TButton", command=lambda: self.adjust_zoom(+0.10)).pack(side="left", padx=2)

        ttk.Button(row2, text="Copy Defanged IOCs", style="TopBar.TButton", command=self.copy_defanged_iocs_to_clipboard).pack(
            side="right", padx=(8, 0)
        )
        ttk.Button(row2, text="Export CSV", style="TopBar.TButton", command=self.export_csv_dialog).pack(
            side="right", padx=(8, 0)
        )
        ttk.Button(row2, text="Export JSON", style="TopBar.TButton", command=self.export_json_dialog).pack(
            side="right", padx=(8, 0)
        )

        subbar = tk.Frame(self, bg=PALETTE["bg_subbar"], padx=16, pady=6)
        subbar.pack(side="top", fill="x")

        proj_tag = tk.Label(subbar, text="Project:", bg=PALETTE["bg_subbar"], fg="#94A3B8")
        proj_tag.pack(side="left")
        self._register_tk_font(proj_tag, "Segoe UI", 10, "bold")

        proj_ent = tk.Entry(
            subbar,
            textvariable=self.project_title_var,
            width=26,
            bg="#0F172A",
            fg="#F8FAFC",
            insertbackground="#F8FAFC",
            relief="solid",
            bd=1,
        )
        proj_ent.pack(side="left", padx=(4, 12), ipady=2)
        self._register_tk_font(proj_ent, "Segoe UI", 10, "bold")

        team_tag = tk.Label(subbar, text="Team:", bg=PALETTE["bg_subbar"], fg="#94A3B8")
        team_tag.pack(side="left")
        self._register_tk_font(team_tag, "Segoe UI", 10, "bold")

        team_ent = tk.Entry(
            subbar,
            textvariable=self.team_code_var,
            width=12,
            bg="#0F172A",
            fg="#6EE7B7",
            insertbackground="#F8FAFC",
            relief="solid",
            bd=1,
        )
        team_ent.pack(side="left", padx=(4, 12), ipady=2)
        self._register_tk_font(team_ent, "Segoe UI", 10, "bold")

        lab_tag = tk.Label(subbar, text="Lab:", bg=PALETTE["bg_subbar"], fg="#94A3B8")
        lab_tag.pack(side="left")
        self._register_tk_font(lab_tag, "Segoe UI", 10, "bold")

        lab_ent = tk.Entry(
            subbar,
            textvariable=self.lab_group_var,
            width=8,
            bg="#0F172A",
            fg="#6EE7B7",
            insertbackground="#F8FAFC",
            relief="solid",
            bd=1,
        )
        lab_ent.pack(side="left", padx=(4, 14), ipady=2)
        self._register_tk_font(lab_ent, "Segoe UI", 10, "bold")

        self.target_var = tk.StringVar(value="No .eml file or folder selected yet.")
        target_lbl = tk.Label(subbar, textvariable=self.target_var, bg=PALETTE["bg_subbar"], fg="#E2E8F0", anchor="w")
        target_lbl.pack(side="left", fill="x", expand=True)
        self._register_tk_font(target_lbl, "Consolas", 10)

        pan_hint = tk.Label(
            subbar,
            text="⇆ Drag bottom/right bars (or Shift + Wheel) to pan",
            bg=PALETTE["bg_subbar"],
            fg="#93C5FD",
            anchor="e",
        )
        pan_hint.pack(side="right")
        self._register_tk_font(pan_hint, "Segoe UI", 10, "bold")

    # =========================================================================
    # SCROLLABLE MAIN VIEWPORT
    # =========================================================================
    def _build_scrollable_main_viewport(self) -> None:
        viewport = ttk.Frame(self)
        viewport.pack(side="top", fill="both", expand=True)
        viewport.rowconfigure(0, weight=1)
        viewport.columnconfigure(0, weight=1)

        self.main_canvas = tk.Canvas(viewport, bg=PALETTE["bg_app"], highlightthickness=0, bd=0)
        self.main_vscroll = ttk.Scrollbar(viewport, orient="vertical", command=self.main_canvas.yview)
        self.main_hscroll = ttk.Scrollbar(viewport, orient="horizontal", command=self.main_canvas.xview)
        self.main_canvas.configure(yscrollcommand=self.main_vscroll.set, xscrollcommand=self.main_hscroll.set)

        self.main_canvas.grid(row=0, column=0, sticky="nsew")
        self.main_vscroll.grid(row=0, column=1, sticky="ns")
        self.main_hscroll.grid(row=1, column=0, sticky="ew")

        self.workspace_inner = ttk.Frame(self.main_canvas, padding=12)
        self._canvas_window_id = self.main_canvas.create_window((0, 0), window=self.workspace_inner, anchor="nw")

        self.main_canvas.bind("<Configure>", self._on_canvas_configure)
        self.workspace_inner.bind("<Configure>", lambda _e: self._refresh_canvas_scrollregion())

        self._build_workspace_contents(self.workspace_inner)

    def _on_canvas_configure(self, event: tk.Event) -> None:  # type: ignore[type-arg]
        min_w = int(round(self.BASE_MIN_WORKSPACE_W * self.ui_scale))
        min_h = int(round(self.BASE_MIN_WORKSPACE_H * self.ui_scale))
        self.main_canvas.itemconfigure(self._canvas_window_id, width=max(event.width, min_w), height=max(event.height, min_h))
        self._refresh_canvas_scrollregion()

    def _refresh_canvas_scrollregion(self) -> None:
        self.update_idletasks()
        min_w = int(round(self.BASE_MIN_WORKSPACE_W * self.ui_scale))
        min_h = int(round(self.BASE_MIN_WORKSPACE_H * self.ui_scale))
        cur_w = max(self.main_canvas.winfo_width(), min_w, self.workspace_inner.winfo_reqwidth())
        cur_h = max(self.main_canvas.winfo_height(), min_h, self.workspace_inner.winfo_reqheight())
        self.main_canvas.itemconfigure(self._canvas_window_id, width=cur_w, height=cur_h)
        self.main_canvas.configure(scrollregion=(0, 0, cur_w, cur_h))

    def _bind_scroll_and_zoom_shortcuts(self) -> None:
        self.bind_all("<Control-plus>", lambda _e: self.adjust_zoom(+0.10))
        self.bind_all("<Control-equal>", lambda _e: self.adjust_zoom(+0.10))
        self.bind_all("<Control-minus>", lambda _e: self.adjust_zoom(-0.10))
        self.bind_all("<Shift-MouseWheel>", self._on_shift_mousewheel)
        self.bind_all("<MouseWheel>", self._on_mousewheel)

    def _on_shift_mousewheel(self, event: tk.Event) -> None:  # type: ignore[type-arg]
        units = -2 if event.delta > 0 else 2
        if isinstance(event.widget, ttk.Treeview):
            event.widget.xview_scroll(units, "units")
        else:
            self.main_canvas.xview_scroll(units, "units")

    def _on_mousewheel(self, event: tk.Event) -> None:  # type: ignore[type-arg]
        if isinstance(event.widget, (ttk.Treeview, tk.Text)):
            return
        self.main_canvas.yview_scroll(-1 if event.delta > 0 else 1, "units")

    # =========================================================================
    # WORKSPACE CONTENTS
    # =========================================================================
    def _build_workspace_contents(self, parent: ttk.Frame) -> None:
        paned = ttk.PanedWindow(parent, orient="horizontal")
        paned.pack(fill="both", expand=True)

        left_frame = ttk.LabelFrame(paned, text=" Triaged .eml Samples (E01–E10 / Custom) ", style="Card.TLabelframe", padding=10)
        paned.add(left_frame, weight=1)

        s_wrap, self.sample_tree = _make_scrollable_treeview(left_frame, ("id", "file", "score", "verdict"), height=18)
        s_wrap.pack(fill="both", expand=True)

        self.sample_tree.heading("id", text="ID")
        self.sample_tree.heading("file", text="Sample (.eml)")
        self.sample_tree.heading("score", text="Score")
        self.sample_tree.heading("verdict", text="Verdict")
        self._register_col(self.sample_tree, "id", 65, anchor="center")
        self._register_col(self.sample_tree, "file", 265, anchor="w")
        self._register_col(self.sample_tree, "score", 95, anchor="center")
        self._register_col(self.sample_tree, "verdict", 130, anchor="center")
        self._apply_treeview_tags(self.sample_tree)
        self.sample_tree.bind("<<TreeviewSelect>>", self._on_sample_selected)

        right_container = ttk.Frame(paned)
        paned.add(right_container, weight=4)

        self.notebook = ttk.Notebook(right_container)
        self.notebook.pack(fill="both", expand=True)

        self.tab_headers = ttk.Frame(self.notebook, padding=10)
        self.tab_urls_att = ttk.Frame(self.notebook, padding=10)
        self.tab_scoring = ttk.Frame(self.notebook, padding=10)

        self.notebook.add(self.tab_headers, text="  Tab 1: Headers & Authentication (TC-02)  ")
        self.notebook.add(self.tab_urls_att, text="  Tab 2: URLs & Attachments (TC-03 Static Only)  ")
        self.notebook.add(self.tab_scoring, text="  Tab 3: 100-Point Rubric & Edge Cases (TC-02..TC-05)  ")

        self._build_tab1_headers()
        self._build_tab2_urls_and_attachments()
        self._build_tab3_scoring_and_notes()

    def _build_status_bar(self) -> None:
        bar = tk.Frame(self, bg="#CBD5E1", padx=16, pady=7)
        bar.pack(side="bottom", fill="x")
        self.status_var = tk.StringVar(
            value="Ready — Offline Static Analysis Mode active (Read-Only). Use bottom/right scrollbars to navigate."
        )
        status_lbl = tk.Label(bar, textvariable=self.status_var, bg="#CBD5E1", fg="#0F172A", anchor="w")
        status_lbl.pack(side="left", fill="x", expand=True)
        self._register_tk_font(status_lbl, "Segoe UI", 11, "bold")

    @staticmethod
    def _apply_treeview_tags(tree: ttk.Treeview) -> None:
        tree.tag_configure("Benign", background=PALETTE["benign_bg"], foreground=PALETTE["benign_fg"])
        tree.tag_configure("Suspicious", background=PALETTE["suspicious_bg"], foreground=PALETTE["suspicious_fg"])
        tree.tag_configure("Phishing", background=PALETTE["phishing_bg"], foreground=PALETTE["phishing_fg"])
        tree.tag_configure("Inconclusive", background=PALETTE["inconclusive_bg"], foreground=PALETTE["inconclusive_fg"])
        tree.tag_configure("OK", background="#FFFFFF", foreground=PALETTE["text_main"])
        tree.tag_configure("Info", background=PALETTE["info_bg"], foreground=PALETTE["text_muted"])
        tree.tag_configure("Warning", background=PALETTE["suspicious_bg"], foreground=PALETTE["suspicious_fg"])
        tree.tag_configure("Mismatch", background=PALETTE["phishing_bg"], foreground=PALETTE["phishing_fg"])
        tree.tag_configure("Missing", background=PALETTE["inconclusive_bg"], foreground=PALETTE["inconclusive_fg"])
        tree.tag_configure("Malformed", background=PALETTE["inconclusive_bg"], foreground=PALETTE["inconclusive_fg"])

    # =========================================================================
    # TAB 1: HEADERS & AUTHENTICATION
    # =========================================================================
    def _build_tab1_headers(self) -> None:
        pane = ttk.PanedWindow(self.tab_headers, orient="vertical")
        pane.pack(fill="both", expand=True)

        hdr_frame = ttk.LabelFrame(
            pane,
            text=" Key Envelope & Message Headers (From, Return-Path, Reply-To, Message-ID, X-Originating-IP, Subject, Date) ",
            style="Card.TLabelframe",
            padding=10,
        )
        pane.add(hdr_frame, weight=3)

        h_cols = ("field", "mandatory", "status", "value", "notes")
        h_wrap, self.header_tree = _make_scrollable_treeview(hdr_frame, h_cols, height=7)
        h_wrap.pack(fill="both", expand=True)

        self.header_tree.heading("field", text="Header Field")
        self.header_tree.heading("mandatory", text="RFC 5322")
        self.header_tree.heading("status", text="Status")
        self.header_tree.heading("value", text="Extracted Header Value")
        self.header_tree.heading("notes", text="Alignment / Forensic Notes")

        self._register_col(self.header_tree, "field", 170, anchor="w")
        self._register_col(self.header_tree, "mandatory", 120, anchor="center")
        self._register_col(self.header_tree, "status", 130, anchor="center")
        self._register_col(self.header_tree, "value", 560, anchor="w")
        self._register_col(self.header_tree, "notes", 520, anchor="w")
        self._apply_treeview_tags(self.header_tree)

        auth_frame = ttk.LabelFrame(
            pane,
            text=" Email Authentication & RFC 7489 Domain Alignment (SPF · DKIM · DMARC) ",
            style="Card.TLabelframe",
            padding=10,
        )
        pane.add(auth_frame, weight=2)

        pill_row = tk.Frame(auth_frame, bg=PALETTE["card_bg"])
        pill_row.pack(side="top", fill="x", pady=(0, 8))

        self.auth_pills: dict[str, tk.Label] = {}
        for key, title in (
            ("spf", "SPF"),
            ("dkim", "DKIM"),
            ("dmarc", "DMARC"),
            ("spf_align", "SPF Alignment"),
            ("dkim_align", "DKIM Alignment"),
        ):
            lbl = tk.Label(pill_row, text=f"{title}: —", bg="#E2E8F0", fg="#1E293B", padx=14, pady=8, relief="groove", bd=1)
            lbl.pack(side="left", padx=(0, 10), fill="x", expand=True)
            self._register_tk_font(lbl, "Segoe UI", 12, "bold")
            self.auth_pills[key] = lbl

        auth_txt_wrap = ttk.Frame(auth_frame)
        auth_txt_wrap.pack(side="top", fill="both", expand=True)
        self.auth_issues_text = tk.Text(
            auth_txt_wrap,
            height=3,
            bg="#F8FAFC",
            fg=PALETTE["text_main"],
            wrap="word",
            relief="solid",
            bd=1,
            padx=8,
            pady=6,
            state="disabled",
        )
        auth_txt_scroll = ttk.Scrollbar(auth_txt_wrap, orient="vertical", command=self.auth_issues_text.yview)
        self.auth_issues_text.configure(yscrollcommand=auth_txt_scroll.set)
        self.auth_issues_text.pack(side="left", fill="both", expand=True)
        auth_txt_scroll.pack(side="right", fill="y")
        self._register_tk_font(self.auth_issues_text, "Consolas", 11)

        hop_frame = ttk.LabelFrame(
            pane,
            text=" Received Hop Chain (Bottom-to-Top Order: Hop 1 Origin -> Final MX, Highlighting External Relays & Delays) ",
            style="Card.TLabelframe",
            padding=10,
        )
        pane.add(hop_frame, weight=3)

        r_cols = ("hop", "from_host", "by_host", "proto", "ips", "timestamp", "delay", "anomalies")
        r_wrap, self.hop_tree = _make_scrollable_treeview(hop_frame, r_cols, height=6)
        r_wrap.pack(fill="both", expand=True)

        self.hop_tree.heading("hop", text="Hop #")
        self.hop_tree.heading("from_host", text="From / HELO")
        self.hop_tree.heading("by_host", text="By (Receiving MTA)")
        self.hop_tree.heading("proto", text="Protocol")
        self.hop_tree.heading("ips", text="Hop IP(s) [Defanged]")
        self.hop_tree.heading("timestamp", text="Timestamp (UTC)")
        self.hop_tree.heading("delay", text="Delta")
        self.hop_tree.heading("anomalies", text="Relay Origin / Delay / Clock Skew Notes")

        self._register_col(self.hop_tree, "hop", 80, anchor="center")
        self._register_col(self.hop_tree, "from_host", 320, anchor="w")
        self._register_col(self.hop_tree, "by_host", 280, anchor="w")
        self._register_col(self.hop_tree, "proto", 105, anchor="center")
        self._register_col(self.hop_tree, "ips", 200, anchor="w")
        self._register_col(self.hop_tree, "timestamp", 215, anchor="center")
        self._register_col(self.hop_tree, "delay", 145, anchor="center")
        self._register_col(self.hop_tree, "anomalies", 440, anchor="w")
        self._apply_treeview_tags(self.hop_tree)

    # =========================================================================
    # TAB 2: URLS & ATTACHMENTS (STATIC ONLY)
    # =========================================================================
    def _build_tab2_urls_and_attachments(self) -> None:
        hash_card = ttk.LabelFrame(
            self.tab_urls_att,
            text=" TC-03: Safe Static Handling & ISO/IEC 27037 Baseline SHA-256 (No Live Links, No Execution) ",
            style="Card.TLabelframe",
            padding=10,
        )
        hash_card.pack(side="top", fill="x", pady=(0, 10))

        sha_lbl = tk.Label(hash_card, text="Sample SHA-256:", bg=PALETTE["card_bg"], fg=PALETTE["text_main"])
        sha_lbl.pack(side="left", padx=(0, 8))
        self._register_tk_font(sha_lbl, "Segoe UI", 12, "bold")

        self.eml_hash_var = tk.StringVar(value="—")
        hash_entry = tk.Entry(
            hash_card,
            textvariable=self.eml_hash_var,
            readonlybackground="#F8FAFC",
            fg="#0F172A",
            state="readonly",
            relief="solid",
            bd=1,
            width=66,
        )
        hash_entry.pack(side="left", padx=(0, 12), ipady=4)
        self._register_tk_font(hash_entry, "Consolas", 12, "bold")

        ttk.Button(hash_card, text="Copy Hash", style="Action.TButton", command=self._copy_eml_hash).pack(
            side="left", padx=(0, 14)
        )

        self.eml_meta_var = tk.StringVar(value="File Size: — | Mode: Read-Only Binary ('rb')")
        meta_lbl = tk.Label(hash_card, textvariable=self.eml_meta_var, bg=PALETTE["card_bg"], fg=PALETTE["text_muted"])
        meta_lbl.pack(side="left")
        self._register_tk_font(meta_lbl, "Segoe UI", 11, "bold")

        pane = ttk.PanedWindow(self.tab_urls_att, orient="vertical")
        pane.pack(side="top", fill="both", expand=True)

        url_frame = ttk.LabelFrame(
            pane,
            text=" Extracted & Defanged URLs + Offline Base64 Parameter Decode (Zero Network Resolution) ",
            style="Card.TLabelframe",
            padding=10,
        )
        pane.add(url_frame, weight=1)

        u_cols = ("idx", "source", "risk", "domain", "defanged_url", "decoded_b64", "indicators")
        u_wrap, self.url_tree = _make_scrollable_treeview(url_frame, u_cols, height=7)
        u_wrap.pack(fill="both", expand=True)

        self.url_tree.heading("idx", text="#")
        self.url_tree.heading("source", text="Source Location")
        self.url_tree.heading("risk", text="Risk")
        self.url_tree.heading("domain", text="Defanged Host")
        self.url_tree.heading("defanged_url", text="Defanged URL (hxxps[://] / [.])")
        self.url_tree.heading("decoded_b64", text="Offline Base64 Decoded Value")
        self.url_tree.heading("indicators", text="Typosquat / Redirect / Form Indicators")

        self._register_col(self.url_tree, "idx", 55, anchor="center")
        self._register_col(self.url_tree, "source", 220, anchor="w")
        self._register_col(self.url_tree, "risk", 95, anchor="center")
        self._register_col(self.url_tree, "domain", 240, anchor="w")
        self._register_col(self.url_tree, "defanged_url", 540, anchor="w")
        self._register_col(self.url_tree, "decoded_b64", 330, anchor="w")
        self._register_col(self.url_tree, "indicators", 560, anchor="w")
        self._apply_treeview_tags(self.url_tree)

        att_frame = ttk.LabelFrame(
            pane,
            text=" Attachments & Bounded In-Memory ZIP/Macro Inspection (No Execution, No Disk Extraction) ",
            style="Card.TLabelframe",
            padding=10,
        )
        pane.add(att_frame, weight=1)

        a_cols = ("filename", "ext", "mime", "magic", "sha256", "inner", "flags")
        a_wrap, self.att_tree = _make_scrollable_treeview(att_frame, a_cols, height=7)
        a_wrap.pack(fill="both", expand=True)

        self.att_tree.heading("filename", text="Filename")
        self.att_tree.heading("ext", text="Ext")
        self.att_tree.heading("mime", text="Declared MIME Type")
        self.att_tree.heading("magic", text="Magic Bytes (Hex & Detected Type)")
        self.att_tree.heading("sha256", text="Attachment SHA-256")
        self.att_tree.heading("inner", text="Inner ZIP Entries & Inner SHA-256")
        self.att_tree.heading("flags", text="MIME Mismatch / Double-Ext / Macro Indicators")

        self._register_col(self.att_tree, "filename", 240, anchor="w")
        self._register_col(self.att_tree, "ext", 85, anchor="center")
        self._register_col(self.att_tree, "mime", 250, anchor="w")
        self._register_col(self.att_tree, "magic", 330, anchor="w")
        self._register_col(self.att_tree, "sha256", 490, anchor="w")
        self._register_col(self.att_tree, "inner", 460, anchor="w")
        self._register_col(self.att_tree, "flags", 520, anchor="w")
        self._apply_treeview_tags(self.att_tree)

    # =========================================================================
    # TAB 3: 100-POINT SCORING RUBRIC & EDGE CASES
    # =========================================================================
    def _build_tab3_scoring_and_notes(self) -> None:
        top_split = tk.Frame(self.tab_scoring, bg=PALETTE["bg_app"])
        top_split.pack(side="top", fill="x", pady=(0, 10))

        verdict_card = ttk.LabelFrame(top_split, text=" Classification Verdict ", style="Card.TLabelframe", padding=12)
        verdict_card.pack(side="left", fill="both", padx=(0, 10))

        self.verdict_badge = tk.Label(
            verdict_card,
            text="AWAITING TRIAGE",
            bg="#E2E8F0",
            fg="#1E293B",
            width=24,
            pady=10,
            relief="ridge",
            bd=2,
        )
        self.verdict_badge.pack(side="top", pady=(0, 8))
        self._register_tk_font(self.verdict_badge, "Segoe UI", 16, "bold")

        self.total_score_var = tk.StringVar(value="Total Rubric Score: — / 100")
        tot_lbl = tk.Label(verdict_card, textvariable=self.total_score_var, bg=PALETTE["card_bg"], fg=PALETTE["text_main"])
        tot_lbl.pack(side="top")
        self._register_tk_font(tot_lbl, "Segoe UI", 13, "bold")

        bands_lbl = tk.Label(
            verdict_card,
            text="Bands: 0–24 Benign | 25–59 Suspicious | 60–100 Phishing\nTC-02: Missing/Malformed Headers → Inconclusive (N/A)",
            bg=PALETTE["card_bg"],
            fg=PALETTE["text_muted"],
            justify="center",
        )
        bands_lbl.pack(side="top", pady=(6, 6))
        self._register_tk_font(bands_lbl, "Segoe UI", 10)

        self.mitre_var = tk.StringVar(value="MITRE ATT&CK: None")
        mitre_lbl = tk.Label(
            verdict_card,
            textvariable=self.mitre_var,
            bg=PALETTE["card_bg"],
            fg=PALETTE["accent"],
            wraplength=360,
            justify="center",
        )
        mitre_lbl.pack(side="top")
        self._register_tk_font(mitre_lbl, "Consolas", 10, "bold")

        bars_card = ttk.LabelFrame(
            top_split,
            text=" 100-Point Weighted Rubric Breakdown (Master Workbook Aligned) ",
            style="Card.TLabelframe",
            padding=12,
        )
        bars_card.pack(side="left", fill="both", expand=True)

        self.cat_bars: dict[str, tuple[ttk.Progressbar, tk.StringVar, int]] = {}
        cat_specs = [
            ("auth", "1. Authentication (SPF / DKIM / DMARC)", 30),
            ("headers", "2. Headers & Path (Return-Path, Reply-To, Message-ID, Hop-1 IP)", 20),
            ("urls", "3. URL Indicators (Typosquat, Lookalike, Base64, HTML Form)", 20),
            ("attachments", "4. Attachments (Magic/MIME Mismatch, Double-Ext, Macro, ZIP)", 20),
            ("content", "5. Content Cues (TC-04: isolated keyword 'password' ≤ 3 pts)", 10),
        ]
        for idx, (key, label_text, max_pts) in enumerate(cat_specs):
            c_lbl = tk.Label(bars_card, text=label_text, bg=PALETTE["card_bg"], fg=PALETTE["text_main"], anchor="w")
            c_lbl.grid(row=idx, column=0, sticky="w", padx=(0, 14), pady=4)
            self._register_tk_font(c_lbl, "Segoe UI", 11, "bold")

            pbar = ttk.Progressbar(
                bars_card,
                orient="horizontal",
                maximum=max_pts,
                mode="determinate",
                style="Rubric.Horizontal.TProgressbar",
                length=250,
            )
            pbar.grid(row=idx, column=1, sticky="ew", padx=(0, 14), pady=4)

            val_var = tk.StringVar(value=f"0 / {max_pts}")
            v_lbl = tk.Label(bars_card, textvariable=val_var, bg=PALETTE["card_bg"], fg=PALETTE["text_main"], width=9, anchor="e")
            v_lbl.grid(row=idx, column=2, sticky="e", pady=4)
            self._register_tk_font(v_lbl, "Consolas", 12, "bold")
            self.cat_bars[key] = (pbar, val_var, max_pts)

        bars_card.columnconfigure(1, weight=1)

        bottom_pane = ttk.PanedWindow(self.tab_scoring, orient="vertical")
        bottom_pane.pack(side="top", fill="both", expand=True)

        rules_frame = ttk.LabelFrame(
            bottom_pane,
            text=" Triggered Rubric Rules, Gateway Filters (F1–F5) & Cited Evidence (≥ 2 Items Recorded) ",
            style="Card.TLabelframe",
            padding=10,
        )
        bottom_pane.add(rules_frame, weight=3)

        s_cols = ("rule_id", "category", "points", "description", "evidence")
        sc_wrap, self.score_tree = _make_scrollable_treeview(rules_frame, s_cols, height=6)
        sc_wrap.pack(fill="both", expand=True)

        self.score_tree.heading("rule_id", text="Rule / Control")
        self.score_tree.heading("category", text="Bucket")
        self.score_tree.heading("points", text="Points")
        self.score_tree.heading("description", text="Criterion / Observation")
        self.score_tree.heading("evidence", text="Cited Static Evidence")

        self._register_col(self.score_tree, "rule_id", 190, anchor="w")
        self._register_col(self.score_tree, "category", 145, anchor="center")
        self._register_col(self.score_tree, "points", 100, anchor="center")
        self._register_col(self.score_tree, "description", 450, anchor="w")
        self._register_col(self.score_tree, "evidence", 740, anchor="w")
        self._apply_treeview_tags(self.score_tree)

        notes_container = tk.Frame(bottom_pane, bg=PALETTE["bg_app"])
        bottom_pane.add(notes_container, weight=2)

        edge_frame = ttk.LabelFrame(
            notes_container,
            text=" Edge-Case Rationale — TC-02 (Inconclusive) · TC-03 (Static Safe) · TC-04 ('password' ≤ 3 Cap) ",
            style="Card.TLabelframe",
            padding=10,
        )
        edge_frame.pack(side="left", fill="both", expand=True, padx=(0, 8))

        edge_txt_wrap = ttk.Frame(edge_frame)
        edge_txt_wrap.pack(fill="both", expand=True)
        self.edge_rationale_text = tk.Text(
            edge_txt_wrap,
            height=5,
            bg="#F8FAFC",
            fg=PALETTE["text_main"],
            wrap="word",
            relief="solid",
            bd=1,
            padx=8,
            pady=6,
        )
        edge_scroll = ttk.Scrollbar(edge_txt_wrap, orient="vertical", command=self.edge_rationale_text.yview)
        self.edge_rationale_text.configure(yscrollcommand=edge_scroll.set)
        self.edge_rationale_text.pack(side="left", fill="both", expand=True)
        edge_scroll.pack(side="right", fill="y")
        self._register_tk_font(self.edge_rationale_text, "Segoe UI", 11)

        dual_frame = ttk.LabelFrame(
            notes_container,
            text=" TC-05: Second Analyst Comparison / Variance Note (Repeatability Audit) ",
            style="Card.TLabelframe",
            padding=10,
        )
        dual_frame.pack(side="left", fill="both", expand=True)

        meta_row = tk.Frame(dual_frame, bg=PALETTE["card_bg"])
        meta_row.pack(side="top", fill="x", pady=(0, 8))

        a2_lbl = tk.Label(meta_row, text="2nd Analyst:", bg=PALETTE["card_bg"])
        a2_lbl.pack(side="left")
        self._register_tk_font(a2_lbl, "Segoe UI", 11, "bold")

        self.second_analyst_var = tk.StringVar()
        a2_ent = tk.Entry(meta_row, textvariable=self.second_analyst_var, width=13)
        a2_ent.pack(side="left", padx=(4, 8), ipady=2)
        self._register_tk_font(a2_ent, "Segoe UI", 11)

        s2_lbl = tk.Label(meta_row, text="2nd Score:", bg=PALETTE["card_bg"])
        s2_lbl.pack(side="left")
        self._register_tk_font(s2_lbl, "Segoe UI", 11, "bold")

        self.second_score_var = tk.StringVar()
        self.second_score_var.trace_add("write", lambda *_: self._update_variance_label())
        s2_ent = tk.Entry(meta_row, textvariable=self.second_score_var, width=6)
        s2_ent.pack(side="left", padx=(4, 8), ipady=2)
        self._register_tk_font(s2_ent, "Segoe UI", 11)

        v2_lbl = tk.Label(meta_row, text="2nd Verdict:", bg=PALETTE["card_bg"])
        v2_lbl.pack(side="left")
        self._register_tk_font(v2_lbl, "Segoe UI", 11, "bold")

        self.second_verdict_var = tk.StringVar()
        verdict_cb = ttk.Combobox(
            meta_row,
            textvariable=self.second_verdict_var,
            values=("", "Benign", "Suspicious", "Phishing", "Inconclusive"),
            width=12,
            state="readonly",
        )
        verdict_cb.pack(side="left", padx=(4, 8))
        verdict_cb.bind("<<ComboboxSelected>>", lambda _e: self._update_variance_label())

        self.variance_var = tk.StringVar(value="Variance: —")
        var_lbl = tk.Label(meta_row, textvariable=self.variance_var, bg=PALETTE["card_bg"], fg=PALETTE["accent"])
        var_lbl.pack(side="left", padx=(2, 6))
        self._register_tk_font(var_lbl, "Segoe UI", 11, "bold")

        ttk.Button(meta_row, text="Save Notes", style="Action.TButton", command=self._save_current_notes).pack(side="right")

        dual_txt_wrap = ttk.Frame(dual_frame)
        dual_txt_wrap.pack(fill="both", expand=True)
        self.dual_notes_text = tk.Text(
            dual_txt_wrap,
            height=4,
            bg="#F8FAFC",
            fg=PALETTE["text_main"],
            wrap="word",
            relief="solid",
            bd=1,
            padx=8,
            pady=6,
        )
        dual_scroll = ttk.Scrollbar(dual_txt_wrap, orient="vertical", command=self.dual_notes_text.yview)
        self.dual_notes_text.configure(yscrollcommand=dual_scroll.set)
        self.dual_notes_text.pack(side="left", fill="both", expand=True)
        dual_scroll.pack(side="right", fill="y")
        self._register_tk_font(self.dual_notes_text, "Segoe UI", 11)

    # =========================================================================
    # ACTIONS & EVENT HANDLERS
    # =========================================================================
    def load_official_corpus(self) -> None:
        """Reload the authoritative 10-email E01–E10 corpus from ../samples read-only."""
        repo_samples = REPO_ROOT / "samples"
        if repo_samples.is_dir():
            self.selected_target = repo_samples
            self.target_var.set(f"Authoritative Corpus (Read-Only): {repo_samples}")
            self.run_static_triage()
        else:
            messagebox.showwarning("Corpus Not Found", f"Could not find samples folder at:\n{repo_samples}")

    def select_single_eml(self) -> None:
        chosen = filedialog.askopenfilename(
            title="Select .eml Sample for Static Forensic Triage (Read-Only)",
            initialdir=str(REPO_ROOT / "samples") if (REPO_ROOT / "samples").is_dir() else None,
            filetypes=[("RFC 5322 Email Files", "*.eml"), ("All Files", "*.*")],
        )
        if chosen:
            self.selected_target = Path(chosen)
            self.target_var.set(f"Selected File (Read-Only): {self.selected_target}")
            self.status_var.set(f"Selected {self.selected_target.name}. Click 'Run Static Triage' to analyze.")

    def select_eml_folder(self) -> None:
        chosen = filedialog.askdirectory(
            title="Select Folder Containing .eml Samples (Read-Only)",
            initialdir=str(REPO_ROOT / "samples") if (REPO_ROOT / "samples").is_dir() else None,
        )
        if chosen:
            self.selected_target = Path(chosen)
            count = len(list(self.selected_target.glob("*.eml")))
            self.target_var.set(f"Selected Folder (Read-Only): {self.selected_target} ({count} .eml files)")
            self.status_var.set(f"Selected folder with {count} .eml sample(s). Click 'Run Static Triage' to analyze.")

    def run_static_triage(self) -> None:
        if self.selected_target is None or not self.selected_target.exists():
            messagebox.showwarning("No Sample Selected", "Please select an .eml file or a folder containing .eml samples first.")
            return

        self._save_current_notes()
        eml_files = [self.selected_target] if self.selected_target.is_file() else sorted(self.selected_target.glob("*.eml"))

        if not eml_files:
            messagebox.showinfo("No .eml Files Found", f"No .eml files were found in:\n{self.selected_target}")
            return

        self.reports.clear()
        self.current_index = None
        for item in self.sample_tree.get_children():
            self.sample_tree.delete(item)

        for eml_path in eml_files:
            self.reports.append(analyze_eml_file(eml_path))

        for idx, rep in enumerate(self.reports):
            verdict = rep.scoring.verdict
            self.sample_tree.insert(
                "",
                "end",
                iid=str(idx),
                values=(rep.email_id, rep.file_name, rep.scoring.total_display, verdict),
                tags=(verdict,),
            )

        if self.reports:
            self.sample_tree.selection_set("0")
            self.sample_tree.focus("0")
            self._display_report(0)

        counts = {"Phishing": 0, "Suspicious": 0, "Benign": 0, "Inconclusive": 0}
        for r in self.reports:
            counts[r.scoring.verdict] = counts.get(r.scoring.verdict, 0) + 1

        self.status_var.set(
            f"Static Triage Complete ({len(self.reports)} sample(s)) — "
            f"Phishing: {counts['Phishing']} | Suspicious: {counts['Suspicious']} | "
            f"Benign: {counts['Benign']} | Inconclusive: {counts['Inconclusive']}  [Read-Only / Zero Execution]"
        )
        self._refresh_canvas_scrollregion()

    def _on_sample_selected(self, _event: object) -> None:
        sel = self.sample_tree.selection()
        if not sel:
            return
        new_idx = int(sel[0])
        if new_idx != self.current_index:
            self._save_current_notes()
            self._display_report(new_idx)

    def _save_current_notes(self) -> None:
        if self.current_index is None or not (0 <= self.current_index < len(self.reports)):
            return
        rep = self.reports[self.current_index]
        rep.notes.edge_case_rationale = self.edge_rationale_text.get("1.0", "end-1c").strip()
        rep.notes.second_analyst_name = self.second_analyst_var.get().strip()
        rep.notes.second_analyst_score = self.second_score_var.get().strip()
        rep.notes.second_analyst_verdict = self.second_verdict_var.get().strip()
        rep.notes.dual_analyst_notes = self.dual_notes_text.get("1.0", "end-1c").strip()

    def _update_variance_label(self) -> None:
        if self.current_index is None or not (0 <= self.current_index < len(self.reports)):
            self.variance_var.set("Variance: —")
            return
        primary = self.reports[self.current_index].scoring
        raw_sec = self.second_score_var.get().strip()
        sec_verdict = self.second_verdict_var.get().strip()
        if not raw_sec:
            if sec_verdict:
                agree = "Match" if sec_verdict == primary.verdict else "Diff Verdict!"
                self.variance_var.set(f"Verdict: {agree}")
            else:
                self.variance_var.set("Variance: —")
            return
        if primary.total_score is None:
            self.variance_var.set("Primary=N/A (TC-02)")
            return
        try:
            sec_val = int(raw_sec)
            delta = sec_val - primary.total_score
            agree_txt = (" (Match)" if sec_verdict == primary.verdict else " (Diff Verdict!)") if sec_verdict else ""
            self.variance_var.set(f"Δ = {delta:+d} pts{agree_txt}")
        except ValueError:
            self.variance_var.set("Variance: Invalid #")

    # =========================================================================
    # POPULATE ALL 3 TABS
    # =========================================================================
    def _display_report(self, index: int) -> None:
        self.current_index = index
        rep = self.reports[index]

        # TAB 1
        for iid in self.header_tree.get_children():
            self.header_tree.delete(iid)

        for f_name in ("From", "Return-Path", "Reply-To", "Message-ID", "X-Originating-IP", "Subject", "Date"):
            info = rep.headers.get(f_name)
            if not info:
                continue
            mand_txt = "Mandatory" if info.mandatory else "Forensic"
            tag = info.status if info.status in {"OK", "Info", "Warning", "Mismatch", "Missing", "Malformed"} else "OK"
            self.header_tree.insert(
                "",
                "end",
                values=(info.name, mand_txt, info.status, info.raw_value, info.notes),
                tags=(tag,),
            )

        self._style_auth_pill("spf", "SPF", rep.auth.spf_result)
        self._style_auth_pill("dkim", "DKIM", rep.auth.dkim_result)
        self._style_auth_pill("dmarc", "DMARC", rep.auth.dmarc_result)

        spf_align_str = "Aligned" if rep.auth.spf_aligned is True else ("Mismatch" if rep.auth.spf_aligned is False else "N/A")
        dkim_align_str = "Aligned" if rep.auth.dkim_aligned is True else ("Mismatch" if rep.auth.dkim_aligned is False else "N/A")
        self._style_auth_pill("spf_align", "SPF Align", spf_align_str)
        self._style_auth_pill("dkim_align", "DKIM Align", dkim_align_str)

        issue_lines: list[str] = []
        if not rep.mandatory_headers_valid:
            for err in rep.mandatory_header_errors:
                issue_lines.append(f"[TC-02 MANDATORY HEADER GATE FAILED -> INCONCLUSIVE] {err}")
        for al_err in rep.auth.alignment_issues:
            issue_lines.append(f"[DOMAIN ALIGNMENT] {al_err}")
        if not issue_lines:
            issue_lines.append(
                "[OK] Mandatory RFC 5322 headers valid; SPF/DKIM/DMARC & sender domains show no alignment conflicts."
            )

        self.auth_issues_text.configure(state="normal")
        self.auth_issues_text.delete("1.0", "end")
        self.auth_issues_text.insert("1.0", "\n".join(issue_lines))
        self.auth_issues_text.configure(state="disabled")

        for iid in self.hop_tree.get_children():
            self.hop_tree.delete(iid)

        if not rep.received_hops:
            self.hop_tree.insert(
                "",
                "end",
                values=("0", "(No Received headers present)", "—", "—", "—", "—", "—", "Missing MTA hop trace (TC-02)"),
                tags=("Missing" if not rep.mandatory_headers_valid else "Info",),
            )
        else:
            for hop in rep.received_hops:
                anom_text = "; ".join(hop.anomalies) if hop.anomalies else "Clean internal relay hop"
                if any("Negative" in a or "Excessive" in a or "Suspicious" in a for a in hop.anomalies):
                    hop_tag = "Mismatch"
                elif hop.is_external_origin or hop.anomalies:
                    hop_tag = "Warning"
                else:
                    hop_tag = "OK"
                self.hop_tree.insert(
                    "",
                    "end",
                    values=(
                        hop.hop_index,
                        hop.from_host,
                        hop.by_host,
                        hop.with_proto or "—",
                        ", ".join(hop.ip_addresses) if hop.ip_addresses else "—",
                        hop.timestamp_utc or hop.timestamp_raw or "(missing)",
                        hop.delay_human,
                        anom_text,
                    ),
                    tags=(hop_tag,),
                )

        # TAB 2
        self.eml_hash_var.set(rep.eml_sha256)
        ledger_badge = "✓ Verified in evidence/sha256_ledger.csv" if rep.ledger_verified else "Read-Only Computed SHA-256"
        self.eml_meta_var.set(f"[{rep.email_id}] {rep.file_name}  |  {rep.file_size_bytes:,} bytes  |  {ledger_badge}")

        for iid in self.url_tree.get_children():
            self.url_tree.delete(iid)
        if not rep.urls:
            self.url_tree.insert(
                "",
                "end",
                values=("—", "None", "None", "—", "(No URLs in headers, body, or attachments)", "None", "0 URL indicators"),
                tags=("Info",),
            )
        else:
            for idx_u, u in enumerate(rep.urls, start=1):
                u_tag = "Phishing" if u.risk_level == "High" else ("Suspicious" if u.risk_level == "Medium" else "Benign")
                dec_str = "; ".join(u.decoded_params) if u.decoded_params else "None"
                ind_str = "; ".join(u.indicators) if u.indicators else "Official trusted domain (0 pts)"
                self.url_tree.insert(
                    "",
                    "end",
                    values=(idx_u, u.source, u.risk_level, u.defanged_domain, u.defanged_url, dec_str, ind_str),
                    tags=(u_tag,),
                )

        for iid in self.att_tree.get_children():
            self.att_tree.delete(iid)
        if not rep.attachments:
            self.att_tree.insert(
                "",
                "end",
                values=("(No attachments)", "—", "—", "—", "—", "None", "No file attachments present"),
                tags=("Info",),
            )
        else:
            for att in rep.attachments:
                a_tag = "Phishing" if att.risk_level == "High" else ("Suspicious" if att.risk_level == "Medium" else "Benign")
                if att.inner_hashes:
                    inner_txt = "; ".join(f"{k} (SHA256: {v})" for k, v in att.inner_hashes.items())
                elif att.inner_entries:
                    inner_txt = "; ".join(att.inner_entries)
                else:
                    inner_txt = "None"
                self.att_tree.insert(
                    "",
                    "end",
                    values=(
                        att.filename,
                        att.extension,
                        att.declared_mime,
                        f"{att.magic_hex} ({att.detected_magic_type})",
                        att.sha256,
                        inner_txt,
                        "; ".join(att.flags) if att.flags else "Verified clean baseline (MIME matches magic bytes)",
                    ),
                    tags=(a_tag,),
                )

        # TAB 3
        sc = rep.scoring
        verdict_styles = {
            "Benign": (PALETTE["benign_bg"], PALETTE["benign_fg"], "BENIGN (0–24)"),
            "Suspicious": (PALETTE["suspicious_bg"], PALETTE["suspicious_fg"], "SUSPICIOUS (25–59)"),
            "Phishing": (PALETTE["phishing_bg"], PALETTE["phishing_fg"], "PHISHING (60–100)"),
            "Inconclusive": (PALETTE["inconclusive_bg"], PALETTE["inconclusive_fg"], "INCONCLUSIVE (TC-02)"),
        }
        v_bg, v_fg, v_text = verdict_styles.get(sc.verdict, ("#E2E8F0", "#1E293B", sc.verdict.upper()))
        self.verdict_badge.configure(text=v_text, bg=v_bg, fg=v_fg)
        self.total_score_var.set(f"Total Rubric Score: {sc.total_display}")

        mitre_txt = ", ".join(sc.mitre_techniques) if sc.mitre_techniques else "None"
        filt_txt = ", ".join(f.split(" ")[0] for f in sc.gateway_filters) if sc.gateway_filters else "Pass (0 FP)"
        self.mitre_var.set(f"ATT&CK: {mitre_txt}  |  SEG Controls: {filt_txt}")

        score_map = {
            "auth": sc.auth_score,
            "headers": sc.header_score,
            "urls": sc.url_score,
            "attachments": sc.attachment_score,
            "content": sc.content_score,
        }
        for key, val in score_map.items():
            pbar, var, max_pts = self.cat_bars[key]
            if val is None:
                pbar["value"] = 0
                var.set("N/A")
                pbar.configure(style="Rubric.Horizontal.TProgressbar")
            else:
                pbar["value"] = val
                var.set(f"{val} / {max_pts}")
                ratio = val / max_pts if max_pts else 0
                if ratio >= 0.6:
                    pbar.configure(style="Danger.Horizontal.TProgressbar")
                elif ratio >= 0.25:
                    pbar.configure(style="Warn.Horizontal.TProgressbar")
                else:
                    pbar.configure(style="Clean.Horizontal.TProgressbar")

        for iid in self.score_tree.get_children():
            self.score_tree.delete(iid)

        if not rep.mandatory_headers_valid:
            for err in rep.mandatory_header_errors:
                self.score_tree.insert(
                    "",
                    "end",
                    values=("TC-02-GATE", "mandatory", "N/A", "Mandatory RFC 5322 Header Missing/Malformed", err),
                    tags=("Inconclusive",),
                )

        for item in sc.items:
            row_tag = "Phishing" if item.points >= 10 else ("Suspicious" if item.points >= 4 else "Info")
            self.score_tree.insert(
                "",
                "end",
                values=(item.rule_id, item.category, f"+{item.points}", item.description, item.evidence),
                tags=(row_tag,),
            )

        for gf in sc.gateway_filters:
            self.score_tree.insert(
                "",
                "end",
                values=("SEG-CONTROL", "defense", "FILTER", "Recommended Gateway Filter Triggered", gf),
                tags=("Warning",),
            )

        for obs in sc.positive_observations:
            self.score_tree.insert(
                "",
                "end",
                values=("BASELINE-OBS", "verification", "0", "Supporting Baseline Forensic Observation", obs),
                tags=("Benign",),
            )

        self.edge_rationale_text.delete("1.0", "end")
        self.edge_rationale_text.insert("1.0", rep.notes.edge_case_rationale)

        self.second_analyst_var.set(rep.notes.second_analyst_name)
        self.second_score_var.set(rep.notes.second_analyst_score)
        self.second_verdict_var.set(rep.notes.second_analyst_verdict)
        self.dual_notes_text.delete("1.0", "end")
        self.dual_notes_text.insert("1.0", rep.notes.dual_analyst_notes)
        self._update_variance_label()

    def _style_auth_pill(self, key: str, label: str, value: str) -> None:
        val_low = value.lower()
        if val_low in {"pass", "aligned"}:
            bg, fg = PALETTE["benign_bg"], PALETTE["benign_fg"]
        elif val_low in {"fail", "permerror", "mismatch"}:
            bg, fg = PALETTE["phishing_bg"], PALETTE["phishing_fg"]
        elif val_low in {"softfail", "neutral", "temperror"}:
            bg, fg = PALETTE["suspicious_bg"], PALETTE["suspicious_fg"]
        else:
            bg, fg = "#E2E8F0", "#334155"
        self.auth_pills[key].configure(text=f"{label}: {value.upper()}", bg=bg, fg=fg)

    # =========================================================================
    # METADATA, HELP & EXPORTS
    # =========================================================================
    def get_project_metadata(self) -> ProjectMetadata:
        return ProjectMetadata(
            project_code_title=self.project_title_var.get().strip() or "P07 - Phishing Email Forensics",
            team_code=self.team_code_var.get().strip() or "Team C3-T02",
            lab_group=self.lab_group_var.get().strip() or "Lab C3",
            final_submission_due=self.final_due_str,
            demo_and_viva_window=self.viva_window_str,
        )

    def show_proposal_alignment_info(self) -> None:
        meta = self.get_project_metadata()
        info_msg = (
            f"Project : {meta.project_code_title}\n"
            f"Team    : {meta.team_code}   |   Lab : {meta.lab_group}\n"
            f"Corpus  : {REPO_ROOT / 'samples'} (Read-Only E01–E10)\n"
            f"Safety  : TC-03 Offline / Static Analysis Only (No Live Links, No Execution)\n\n"
            f"Key Milestones (CET231 Fall 2026):\n"
            f"  • Final Submission : {meta.final_submission_due}\n"
            f"  • Demo & Viva      : {meta.demo_and_viva_window}\n\n"
            f"100-Point Rubric & Classification Bands:\n"
            f"  • Authentication (30) + Headers & Path (20) + URL Indicators (20)\n"
            f"    + Attachments (20) + Content Cues (10, isolated keyword <= 3)\n"
            f"  • Benign: 0–24  |  Suspicious: 25–59  |  Phishing: 60–100\n"
            f"  • Inconclusive (N/A): Missing or malformed mandatory RFC 5322 headers\n\n"
            f"Validation Cases:\n"
            f"  • TC-01 : 10/10 corpus emails hashed & classified with >= 2 citations\n"
            f"  • TC-02 : Malformed/incomplete headers (E04) -> Inconclusive (N/A)\n"
            f"  • TC-03 : Safe static handling / defanged URLs / in-memory ZIP & magic bytes\n"
            f"  • TC-04 : Benign 'password' notice (E03) -> capped at 3/100 Benign\n"
            f"  • TC-05 : Repeatability & second-analyst comparison panel"
        )
        messagebox.showinfo("P07 Project Alignment & Milestone Reminder", info_msg)

    def _copy_eml_hash(self) -> None:
        h = self.eml_hash_var.get()
        if h and h != "—":
            self.clipboard_clear()
            self.clipboard_append(h)
            self.update_idletasks()
            self.status_var.set(f"Copied .eml SHA-256 ({h[:16]}...) to clipboard.")

    def copy_defanged_iocs_to_clipboard(self) -> None:
        if not self.reports:
            messagebox.showinfo("No Results", "Run static triage on at least one .eml sample first.")
            return
        self._save_current_notes()
        target_reports = (
            [self.reports[self.current_index]]
            if (self.current_index is not None and len(self.reports) == 1)
            else self.reports
        )
        text = build_defanged_ioc_clipboard_text(target_reports, metadata=self.get_project_metadata())
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update_idletasks()
        self.status_var.set(f"Copied defanged IOCs for {len(target_reports)} sample(s) to clipboard (TC-03 safe).")

    def export_json_dialog(self) -> None:
        if not self.reports:
            messagebox.showinfo("No Results", "Run static triage on at least one .eml sample before exporting.")
            return
        self._save_current_notes()
        out_path = filedialog.asksaveasfilename(
            title="Export Static Forensic Report as JSON",
            defaultextension=".json",
            initialfile="P07_C3-T02_gui_triage_report.json",
            filetypes=[("JSON Files", "*.json")],
        )
        if out_path:
            saved = export_reports_json(self.reports, out_path, metadata=self.get_project_metadata())
            self.status_var.set(f"Saved JSON forensic report ({len(self.reports)} sample(s)) to {saved}")
            messagebox.showinfo("Export Complete", f"JSON report saved successfully:\n{saved}")

    def export_csv_dialog(self) -> None:
        if not self.reports:
            messagebox.showinfo("No Results", "Run static triage on at least one .eml sample before exporting.")
            return
        self._save_current_notes()
        out_path = filedialog.asksaveasfilename(
            title="Export Analysis Workbook & Defanged IOCs as CSV",
            defaultextension=".csv",
            initialfile="P07_C3-T02_gui_triage_workbook.csv",
            filetypes=[("CSV Spreadsheets", "*.csv")],
        )
        if out_path:
            saved = export_reports_csv(self.reports, out_path, metadata=self.get_project_metadata())
            self.status_var.set(f"Saved CSV workbook ({len(self.reports)} sample(s)) to {saved}")
            messagebox.showinfo("Export Complete", f"CSV workbook saved successfully:\n{saved}")


def launch_gui(initial_path: Path | None = None) -> None:
    """Launch the offline Tkinter forensic workbench."""
    app = PhishingForensicsApp(initial_path=initial_path)
    app.mainloop()
