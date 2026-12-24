STYLE = """
QWidget { background: #11171c; color: #e7eff0; font-family: 'Segoe UI'; font-size: 13px; }
QWidget#sidebar { background: #151e24; border-right: 1px solid #243139; }
QWidget#sidebar QLabel, QWidget#sidebar QPushButton { background: transparent; }
QLabel#brand { color: #f0f7f5; font-size: 25px; font-weight: 700; }
QLabel#title { font-size: 29px; font-weight: 700; }
QLabel#section, QLabel#emptyTitle { font-size: 17px; font-weight: 650; }
QLabel#caption, QLabel#subtitle { color: #97aeb4; }
QLabel#caption { font-size: 12px; }
QLabel#metric { color: #eff8f4; font-size: 25px; font-weight: 650; }
QLabel#downloadMetric { color: #75edc5; font-size: 25px; font-weight: 650; }
QLabel#emptyIcon { color: #79e9c3; font-size: 26px; font-weight: 600; }
QLabel#ready { color: #75edc5; font-size: 12px; }
QLabel#warning { color: #f5be72; font-weight: 600; }
QFrame#card, QStackedWidget#queue { background: #172127; border: 1px solid #28383e; border-radius: 10px; }
QFrame#card QLabel, QWidget#empty, QWidget#empty QLabel { background: transparent; }
QFrame#footer { border-top: 1px solid #27353c; }
QPushButton { color: #e7eff0; font-weight: 600; background: #1c2a31; border: 1px solid #31444b;
              border-radius: 7px; min-height: 34px; padding: 0 12px; }
QPushButton:hover { background: #273a42; border-color: #49616a; }
QPushButton:pressed { background: #334952; }
QPushButton:focus, QLineEdit:focus, QSpinBox:focus { border-color: #75edc5; }
QPushButton:disabled { color: #819198; background: #162027; border-color: #26363e; }
QPushButton#primary { color: #102720; background: #77ecc2; border-color: #77ecc2; }
QPushButton#primary:hover { background: #a0f8d7; }
QPushButton#primary:pressed { background: #61d5ac; }
QPushButton#primary:focus { border-color: #e3fff4; }
QPushButton[nav='true'] { text-align: left; border: 1px solid transparent; color: #aec2c7; min-height: 38px; }
QWidget#sidebar QPushButton[nav='true']:hover { color: #ecf9f5; background: #21323a; }
QWidget#sidebar QPushButton[nav='true']:checked { color: #8bf3cf; background: #203a37; border-color: #2c4b45; }
QWidget#sidebar QPushButton[nav='true']:focus { border-color: #75edc5; }
QTabWidget::pane { border: 1px solid #31444b; border-radius: 7px; }
QTabBar::tab { padding: 9px 18px; color: #afc2c7; border-bottom: 2px solid #31444b; }
QTabBar::tab:selected { color: #77ecc2; border-bottom-color: #77ecc2; }
QCheckBox { spacing: 8px; }
QCheckBox::indicator:unchecked { background: #1c2a31; border: 1px solid #728a93; border-radius: 3px; }
QCheckBox::indicator:checked { background: #77ecc2; border: 1px solid #77ecc2; border-radius: 3px; }
QCheckBox::indicator { width: 14px; height: 14px; }
QCheckBox:disabled, QComboBox:disabled { color: #819198; }
QLineEdit, QSpinBox, QDoubleSpinBox, QComboBox { color: #eef7f5; background: #121b21; border: 1px solid #34484f;
                      border-radius: 6px; padding: 6px 8px; selection-background-color: #286356; }
QTableView { background: #172127; alternate-background-color: #18242a; border: 0;
             border-radius: 9px; color: #e7eff0; gridline-color: #273740;
             selection-background-color: #274743; selection-color: #f0faf7; }
QTableView::item { padding: 0 8px; border-bottom: 1px solid #25343a; }
QHeaderView { background: #1e2b32; }
QHeaderView::section { background: #1e2b32; padding: 0 8px; border: 0;
                       border-bottom: 1px solid #31434a; color: #afc2c7; font-weight: 600; }
QScrollBar:vertical { width: 11px; background: #152026; margin: 0; }
QScrollBar::handle:vertical { background: #425962; border-radius: 4px; min-height: 25px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QToolTip { background: #23363e; color: #eff9f8; border: 1px solid #425962; padding: 5px; }
"""
