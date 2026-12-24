from collections import deque
from html import escape
from pathlib import Path
import sys

from PySide6.QtCore import (
    QAbstractTableModel, QLockFile, QModelIndex, QPointF, QRectF, QSize, QStandardPaths,
    Qt, QTimer, QUrl,
)
from PySide6.QtGui import (
    QBrush, QColor, QDesktopServices, QFont, QIcon, QKeySequence, QLinearGradient,
    QPainter, QPainterPath, QPen, QPixmap, QShortcut,
)
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QButtonGroup, QCheckBox, QComboBox, QDialog, QDialogButtonBox,
    QDoubleSpinBox, QFileDialog, QFormLayout, QFrame, QGridLayout, QHBoxLayout, QHeaderView, QLabel,
    QLineEdit, QMainWindow, QMessageBox, QPushButton, QSizePolicy, QSpinBox, QStackedWidget,
    QStyledItemDelegate, QTableView, QTabWidget, QVBoxLayout, QWidget,
)

from engine import Engine, Preferences, Snapshot
from flux_style import STYLE
from security import adapters, check_destination


STATUS = {
    "blocked": ("Aguardando VPN", "#e2be7f"),
    "waiting": ("Buscando pares", "#a2b7bd"),
    "metadata": ("Buscando metadados", "#a2b7bd"),
    "checking": ("Verificando", "#e2be7f"),
    "downloading": ("Baixando", "#76edc4"),
    "seeding": ("Compartilhando", "#95d3fb"),
    "paused": ("Pausado", "#e2be7f"),
    "error": ("Erro", "#ff9d9d"),
}

SCANS = {
    "": ("—", ""),
    "off": ("Desativado", "Verificação automática desativada."),
    "pending": ("Na fila", "Aguardando gravação ou outra verificação."),
    "running": ("Verificando", "O Microsoft Defender está verificando esta pasta."),
    "finished": ("Concluída", "Verificação concluída. Consulte o Histórico de proteção do Windows "
                              "para ver possíveis ações. Clique duas vezes para verificar de novo."),
    "failed": ("Atenção", "Falha ou ação necessária. Consulte o Histórico de proteção do Windows."),
}


def size_text(value: int):
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            number = f"{value:.0f}" if unit == "B" or value >= 100 else f"{value:.1f}"
            return f"{number.replace('.', ',')} {unit}"
        value /= 1024


def speed_text(value: int):
    return f"{size_text(value)}/s"


def eta_text(seconds: int | None):
    if seconds is None:
        return "—"
    hours, leftover = divmod(seconds, 3600)
    minutes, seconds = divmod(leftover, 60)
    if hours >= 24:
        days, hours = divmod(hours, 24)
        return f"{days} d {hours} h"
    if hours:
        return f"{hours} h {minutes:02d} min"
    return f"{minutes} min {seconds:02d} s" if minutes else f"{seconds} s"


def label(value, name=None):
    widget = QLabel(value)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    if name:
        widget.setObjectName(name)
    return widget


def button(value, action, name=None):
    widget = QPushButton(value)
    if name:
        widget.setObjectName(name)
    widget.clicked.connect(action)
    return widget


def logo():
    pixmap = QPixmap(48, 48)
    pixmap.fill(Qt.GlobalColor.transparent)
    with QPainter(pixmap) as painter:
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#77ecc2"))
        painter.drawRoundedRect(QRectF(2, 2, 44, 44), 12, 12)
        pen = QPen(QColor("#123329"), 4)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        painter.setPen(pen)
        path = QPainterPath(QPointF(24, 12))
        path.lineTo(24, 29)
        path.moveTo(16, 22)
        path.lineTo(24, 30)
        path.lineTo(32, 22)
        path.moveTo(15, 36)
        path.lineTo(33, 36)
        painter.drawPath(path)
    return pixmap


class SpeedHistory(QWidget):
    def __init__(self):
        super().__init__()
        self.samples = deque(maxlen=60)
        self.setMinimumHeight(37)
        self.setAccessibleName("Gráfico da velocidade de download nos últimos 60 segundos")

    def append(self, value):
        self.samples.append(value)
        self.update()

    def average(self):
        return sum(self.samples) // len(self.samples) if self.samples else 0

    def paintEvent(self, event):
        if not self.samples:
            return
        width = self.width() - 2
        bottom = self.height() - 3
        peak = max(max(self.samples), 1) * 1.12
        with QPainter(self) as painter:
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.setPen(QColor("#2c4146"))
            for fraction in (0.25, 0.60, 1.0):
                y = bottom * fraction
                painter.drawLine(QPointF(1, y), QPointF(width + 1, y))
            trace = QPainterPath()
            start = 60 - len(self.samples)
            for index, value in enumerate(self.samples):
                point = QPointF(1 + (start + index) * width / 59, bottom - value * (bottom - 2) / peak)
                if index:
                    trace.lineTo(point)
                else:
                    trace.moveTo(point)
            fill = QPainterPath(trace)
            fill.lineTo(width + 1, bottom)
            fill.lineTo(1 + start * width / 59, bottom)
            fill.closeSubpath()
            gradient = QLinearGradient(0, 0, 0, bottom)
            gradient.setColorAt(0, QColor(85, 223, 179, 100))
            gradient.setColorAt(1, QColor(85, 223, 179, 10))
            painter.fillPath(fill, QBrush(gradient))
            painter.setPen(QPen(QColor("#77ecc2"), 1.6))
            painter.drawPath(trace)


class TransferModel(QAbstractTableModel):
    HEADERS = ("Nome", "Progresso", "Estado", "Tamanho", "Download", "Pares", "Tempo restante", "Defender")

    def __init__(self):
        super().__init__()
        self.rows: list[Snapshot] = []

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.HEADERS)

    def headerData(self, section, orientation, role):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.HEADERS[section]
        return None

    def data(self, index, role):
        if not index.isValid():
            return None
        item = self.rows[index.row()]
        column = index.column()
        if role == Qt.ItemDataRole.UserRole and column == 1:
            return item.progress
        if role == Qt.ItemDataRole.ToolTipRole:
            if column == 7:
                detail = SCANS[item.scan][1]
                if item.scan == "failed":
                    detail += " Clique duas vezes para tentar de novo."
                return detail
            if column == 5 and not item.error:
                return f"Pares conectados: {item.peers}\nCom o arquivo completo: {item.seeds}"
            if column == 2 and item.done and not item.error:
                return f"Proporção enviada (ratio) · {item.ratio:.2f}".replace(".", ",")
            detail = "\n\n".join(filter(None, (item.error or item.name, item.warning)))
            return "<qt>" + escape(detail).replace("\n", "<br>") + "</qt>"
        if role == Qt.ItemDataRole.ForegroundRole:
            if (column == 0 and item.warning) or (column == 7 and item.scan == "failed"):
                return QBrush(QColor("#f5be72"))
        if role == Qt.ItemDataRole.ForegroundRole and column == 2:
            return QBrush(QColor(STATUS[item.phase][1]))
        if role == Qt.ItemDataRole.DisplayRole:
            return (
                ("⚠ " if item.warning else "") + item.name, f"{item.progress:.0%}", STATUS[item.phase][0],
                size_text(item.size) if item.size or item.done else "—",
                speed_text(item.down) if item.down else "—", str(item.peers), eta_text(item.eta),
                SCANS[item.scan][0],
            )[column]
        return None

    def update_rows(self, items):
        if [row.identifier for row in self.rows] != [row.identifier for row in items]:
            self.beginResetModel()
            self.rows = items
            self.endResetModel()
        elif items != self.rows:
            self.rows = items
            self.dataChanged.emit(self.index(0, 0), self.index(len(items) - 1, len(self.HEADERS) - 1))


class ProgressDelegate(QStyledItemDelegate):
    def paint(self, painter, option, index):
        background = type(option)(option)
        self.initStyleOption(background, index)
        background.text = ""
        style = option.widget.style()
        style.drawControl(style.ControlElement.CE_ItemViewItem, background, painter, option.widget)
        progress = min(1.0, max(0.0, index.data(Qt.ItemDataRole.UserRole)))
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        rect = option.rect.adjusted(8, 0, -8, 0)
        track = QRectF(rect.left(), rect.center().y() - 3, rect.width() - 37, 7)
        painter.setBrush(QColor("#344b53"))
        painter.drawRoundedRect(track, 3.5, 3.5)
        if progress:
            track.setWidth(max(3.5, track.width() * progress))
            painter.setBrush(QColor("#77ecc2"))
            painter.drawRoundedRect(track, 3.5, 3.5)
        painter.setPen(QColor("#c1d5d8"))
        painter.drawText(rect, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, f"{progress:.0%}")
        painter.restore()


class SettingsDialog(QDialog):
    def __init__(self, preferences: Preferences, parent):
        super().__init__(parent)
        self.setWindowTitle("Configurações")
        self.setMinimumWidth(630)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(18, 18, 18, 16)
        outer.setSpacing(16)
        tabs = QTabWidget()
        tabs.setUsesScrollButtons(False)
        outer.addWidget(tabs)
        general = QWidget()
        tabs.addTab(general, "Geral")
        layout = QFormLayout(general)
        layout.setContentsMargins(16, 20, 16, 20)
        layout.setVerticalSpacing(13)

        self.folder = QLineEdit(preferences.folder)
        folder_layout = QHBoxLayout()
        folder_layout.addWidget(self.folder, 1)
        folder_layout.addWidget(button("Escolher…", self.choose_folder))
        layout.addRow("Pasta para novos downloads", folder_layout)
        self.port = QSpinBox()
        self.port.setRange(1024, 65535)
        self.port.setValue(preferences.port)
        layout.addRow("Porta de entrada", self.port)
        self.strict_port = QCheckBox("Não tentar outra porta se esta estiver ocupada")
        self.strict_port.setChecked(preferences.strict_port)
        layout.addRow("", self.strict_port)
        self.connections = QSpinBox()
        self.connections.setRange(40, 1000)
        self.connections.setValue(preferences.connections)
        layout.addRow("Limite global de conexões", self.connections)
        self.upload = QSpinBox()
        self.upload.setRange(0, 1_048_576)
        self.upload.setSuffix(" KiB/s")
        self.upload.setSpecialValueText("Sem limite")
        self.upload.setValue(preferences.upload_kib)
        layout.addRow("Limite de upload", self.upload)
        self.mapping = QCheckBox("Tentar abrir a porta no roteador via UPnP ou NAT-PMP")
        self.mapping.setChecked(preferences.router_mapping)
        layout.addRow("Acesso de entrada", self.mapping)
        layout.addRow(label("Compartilhamento", "section"))
        self.stop_finished = QCheckBox("Pausar após o download quando atingir a meta")
        self.stop_finished.setChecked(preferences.stop_finished)
        layout.addRow(self.stop_finished)
        self.seed_ratio = QDoubleSpinBox()
        self.seed_ratio.setRange(0, 100)
        self.seed_ratio.setDecimals(2)
        self.seed_ratio.setSingleStep(.25)
        self.seed_ratio.setSpecialValueText("Imediatamente")
        self.seed_ratio.setValue(preferences.seed_ratio)
        self.seed_ratio.setEnabled(preferences.stop_finished)
        self.stop_finished.toggled.connect(self.seed_ratio.setEnabled)
        layout.addRow("Proporção de envio (ratio)", self.seed_ratio)
        note = label("Com meta 1,00, você envia o equivalente ao que baixou. Pausar imediatamente "
                     "reduz a disponibilidade para outros pares. Confira as regras do seu rastreador.", "caption")
        note.setWordWrap(True)
        layout.addRow(note)

        security = QWidget()
        tabs.addTab(security, "Segurança")
        options = QVBoxLayout(security)
        options.setContentsMargins(16, 14, 16, 16)
        options.setSpacing(9)

        def option(text, checked):
            control = QCheckBox(text)
            control.setChecked(checked)
            options.addWidget(control)
            return control

        def hint(text):
            detail = label(text, "caption")
            detail.setWordWrap(True)
            options.addWidget(detail)

        options.addWidget(label("Arquivos", "section"))
        self.warn_files = option("Avisar sobre executáveis, scripts e nomes suspeitos", preferences.warn_files)
        self.defender = option("Verificar a pasta com o Microsoft Defender ao concluir", preferences.defender)
        options.addSpacing(5)
        options.addWidget(label("Rede", "section"))
        self.privacy = option("Desativar descoberta de pares por DHT, PEX e LSD", preferences.privacy)
        options.addWidget(label("Seu IP continua visível aos pares.", "warning"))
        hint("Também desativa a abertura automática de portas e reduz a identificação do cliente. "
             "Links sem rastreadores podem não iniciar.")
        crypt = QHBoxLayout()
        crypt.addWidget(label("Criptografia entre pares (MSE/PE)"))
        self.encryption = QComboBox()
        self.encryption.setAccessibleName("Criptografia entre pares")
        for text, mode in (("Desativada", "off"), ("Preferir criptografia", "prefer"),
                           ("Exigir criptografia", "require")):
            self.encryption.addItem(text, mode)
        self.encryption.setCurrentIndex(self.encryption.findData(preferences.encryption))
        crypt.addWidget(self.encryption, 1)
        options.addLayout(crypt)
        hint("Preferir aceita conexões sem criptografia. Exigir usa RC4 e pode reduzir o número de pares.")
        self.vpn = option("Usar somente o adaptador selecionado (VPN)", bool(preferences.vpn))
        self.interface = QComboBox()
        self.interface.setAccessibleName("Adaptador da VPN")
        self.interface.addItem("Escolha o adaptador da sua VPN…", "")
        for adapter in sorted(adapters(), key=lambda a: (not a.addresses, a.name)):
            state = adapter.families or "sem IP disponível"
            self.interface.addItem(f"{adapter.name} · {state}", adapter.key)
        if preferences.vpn and self.interface.findData(preferences.vpn) < 0:
            self.interface.addItem(f"{preferences.vpn.partition('|')[2]} · ausente", preferences.vpn)
        self.interface.setCurrentIndex(self.interface.findData(preferences.vpn))
        options.addWidget(self.interface)
        hint("O Fluxo bloqueia IPv4 ou IPv6 se faltar o respectivo endereço no adaptador. Sem ambos, "
             "aguarda a VPN. Mantenha o kill switch ligado. O Fluxo não verifica o estado do túnel.")
        options.addStretch()
        self.vpn.toggled.connect(self.update_network_options)
        self.privacy.toggled.connect(self.update_network_options)
        self.update_network_options()
        controls = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        controls.button(QDialogButtonBox.StandardButton.Save).setText("Salvar")
        controls.button(QDialogButtonBox.StandardButton.Cancel).setText("Cancelar")
        controls.accepted.connect(self.accept)
        controls.rejected.connect(self.reject)
        outer.addWidget(controls)

    def update_network_options(self):
        self.interface.setEnabled(self.vpn.isChecked())
        self.mapping.setEnabled(not (self.vpn.isChecked() or self.privacy.isChecked()))

    def choose_folder(self):
        selected = QFileDialog.getExistingDirectory(self, "Pasta para novos downloads", self.folder.text())
        if selected:
            self.folder.setText(selected)

    def preferences(self):
        folder = Path(self.folder.text().strip()).expanduser()
        if not folder.is_absolute():
            raise ValueError("Informe um caminho absoluto para a pasta de downloads.")
        if self.vpn.isChecked() and not self.interface.currentData():
            raise ValueError("Escolha o adaptador da VPN na aba Segurança.")
        return Preferences(
            str(folder), self.port.value(), self.upload.value(), self.connections.value(),
            router_mapping=self.mapping.isChecked(), privacy=self.privacy.isChecked(),
            encryption=self.encryption.currentData(), strict_port=self.strict_port.isChecked(),
            vpn=self.interface.currentData() if self.vpn.isChecked() else "",
            warn_files=self.warn_files.isChecked(), defender=self.defender.isChecked(),
            stop_finished=self.stop_finished.isChecked(), seed_ratio=self.seed_ratio.value(),
        )


class MainWindow(QMainWindow):
    FILTERS = ("Todas", "Em andamento", "Concluídas", "Pausadas")

    def __init__(self, engine: Engine, icon: QPixmap):
        super().__init__()
        self.engine = engine
        self.items: list[Snapshot] = []
        self.setWindowTitle("Fluxo · Cliente BitTorrent")
        self.setWindowIcon(QIcon(icon))
        self.setMinimumSize(970, 620)
        self.resize(1170, 720)
        self.setAcceptDrops(True)

        root = QWidget()
        self.setCentralWidget(root)
        body = QHBoxLayout(root)
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        body.addWidget(self._sidebar(icon))
        main = QVBoxLayout()
        main.setContentsMargins(25, 21, 25, 12)
        main.setSpacing(14)
        body.addLayout(main, 1)
        self._heading(main)
        self._overview(main)
        self._queue(main)
        self._footer(main)

        QShortcut(QKeySequence("Ctrl+O"), self, activated=self.choose_files)
        QShortcut(QKeySequence("Ctrl+L"), self, activated=self.magnet_dialog)
        QShortcut(QKeySequence("Ctrl+F"), self, activated=self.search.setFocus)
        self.timer = QTimer(self, interval=1000)
        self.timer.timeout.connect(self.refresh)
        self.refresh()
        self.timer.start()

    def _sidebar(self, icon):
        sidebar = QWidget(objectName="sidebar")
        sidebar.setFixedWidth(182)
        vertical = QVBoxLayout(sidebar)
        vertical.setContentsMargins(13, 22, 13, 17)
        vertical.setSpacing(5)
        brand = QHBoxLayout()
        brand.setContentsMargins(6, 0, 0, 0)
        mark = QLabel()
        mark.setPixmap(icon.scaled(QSize(34, 34), Qt.AspectRatioMode.KeepAspectRatio,
                                   Qt.TransformationMode.SmoothTransformation))
        brand.addWidget(mark)
        brand.addWidget(label("Fluxo", "brand"))
        brand.addStretch()
        vertical.addLayout(brand)
        vertical.addSpacing(29)

        self.filters = QButtonGroup(self)
        self.nav_buttons = []
        for index, title in enumerate(self.FILTERS):
            control = QPushButton(title, checkable=True)
            control.setProperty("nav", True)
            self.filters.addButton(control, index)
            self.nav_buttons.append(control)
            vertical.addWidget(control)
        self.nav_buttons[0].setChecked(True)
        self.filters.idClicked.connect(lambda _: self.apply_filter())
        vertical.addStretch()
        for title, handler in (("Pasta de downloads", self.open_downloads), ("Configurações", self.settings)):
            control = button(title, handler)
            control.setProperty("nav", True)
            vertical.addWidget(control)
        return sidebar

    def _heading(self, main):
        top = QHBoxLayout()
        titles = QVBoxLayout()
        titles.setSpacing(3)
        titles.addWidget(label("Transferências", "title"))
        self.summary = label("", "subtitle")
        titles.addWidget(self.summary)
        top.addLayout(titles)
        top.addStretch()
        top.addWidget(button("Link magnet", self.magnet_dialog))
        top.addWidget(button("＋ Arquivo .torrent", self.choose_files, "primary"))
        main.addLayout(top)

    def _overview(self, main):
        row = QHBoxLayout()
        row.setSpacing(10)
        self.metrics = []
        for index, title in enumerate(("↓ Download", "↑ Upload", "Pares conectados")):
            card = QFrame(objectName="card")
            box = QVBoxLayout(card)
            box.setContentsMargins(13, 9, 13, 9)
            box.setSpacing(1)
            box.addWidget(label(title, "caption"))
            metric = label("0", "downloadMetric" if index == 0 else "metric")
            self.metrics.append(metric)
            box.addWidget(metric)
            box.addStretch()
            row.addWidget(card, 2)

        chart_card = QFrame(objectName="card")
        chart_layout = QVBoxLayout(chart_card)
        chart_layout.setContentsMargins(12, 9, 12, 7)
        chart_layout.setSpacing(1)
        self.chart_title = label("", "caption")
        chart_layout.addWidget(self.chart_title)
        self.chart = SpeedHistory()
        chart_layout.addWidget(self.chart, 1)
        row.addWidget(chart_card, 3)
        main.addLayout(row)

    def _queue(self, main):
        tools = QHBoxLayout()
        self.list_title = label("Todas", "section")
        tools.addWidget(self.list_title)
        tools.addStretch()
        self.pause_button = button("Pausar", lambda: self.pause_selected(True))
        self.resume_button = button("Retomar", lambda: self.pause_selected(False))
        self.open_button = button("Abrir pasta", self.open_selected)
        self.remove_button = button("Remover", self.remove_selected)
        for control in (self.pause_button, self.resume_button, self.open_button, self.remove_button):
            tools.addWidget(control)
        self.search = QLineEdit(placeholderText="Buscar pelo nome…")
        self.search.setAccessibleName("Buscar transferências pelo nome")
        self.search.setClearButtonEnabled(True)
        self.search.setMaximumWidth(170)
        self.search.textChanged.connect(lambda _: self.apply_filter())
        tools.addWidget(self.search)
        main.addLayout(tools)

        self.stack = QStackedWidget(objectName="queue")
        self.model = TransferModel()
        self.table = QTableView()
        self.table.setAccessibleName("Lista de transferências")
        self.table.setModel(self.model)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(43)
        header = self.table.horizontalHeader()
        header.setFixedHeight(36)
        header.setMinimumSectionSize(42)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for column, width in enumerate((110, 133, 83, 88, 51, 110, 98), start=1):
            header.resizeSection(column, width)
        self.progress_delegate = ProgressDelegate(self.table)
        self.table.setItemDelegateForColumn(1, self.progress_delegate)
        self.table.selectionModel().selectionChanged.connect(self._update_actions)
        self.table.doubleClicked.connect(self.activate_item)
        self.stack.addWidget(self.table)

        empty = QWidget(objectName="empty")
        message = QVBoxLayout(empty)
        message.setSpacing(6)
        message.addStretch()
        symbol = label("↓", "emptyIcon")
        symbol.setAlignment(Qt.AlignmentFlag.AlignCenter)
        message.addWidget(symbol)
        self.empty_title = label("Nenhuma transferência", "emptyTitle")
        self.empty_hint = label("Arraste um arquivo .torrent para cá ou adicione um link magnet.", "subtitle")
        for item in (self.empty_title, self.empty_hint):
            item.setAlignment(Qt.AlignmentFlag.AlignCenter)
            item.setWordWrap(True)
            message.addWidget(item)
        message.addStretch()
        self.stack.addWidget(empty)
        main.addWidget(self.stack, 1)

    def _footer(self, main):
        footer = QFrame(objectName="footer")
        row = QGridLayout(footer)
        row.setContentsMargins(0, 8, 0, 0)
        row.setColumnStretch(1, 1)
        self.network = label("", "ready")
        row.addWidget(self.network, 0, 0)
        self.feedback = label("", "caption")
        self.feedback.setAlignment(Qt.AlignmentFlag.AlignRight)
        self.feedback.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        row.addWidget(self.feedback, 0, 1)
        self.feedback_timer = QTimer(self, singleShot=True, interval=5500)
        self.feedback_timer.timeout.connect(self.feedback.clear)
        main.addWidget(footer)

    def refresh(self, sample=True):
        self.items = self.engine.poll()
        download = sum(item.down for item in self.items)
        self.metrics[0].setText(speed_text(download))
        self.metrics[1].setText(speed_text(sum(item.up for item in self.items)))
        self.metrics[2].setText(str(sum(item.peers for item in self.items)))
        if sample:
            self.chart.append(download)
            self.chart_title.setText(f"Média de download ({len(self.chart.samples)} s) · {speed_text(self.chart.average())}")
        active = sum(not item.paused and not item.done and not item.error and item.phase != "blocked"
                     for item in self.items)
        self.summary.setText(f"{len(self.items)} na lista · {active} em andamento")
        port = self.engine.session.listen_port()
        network = f"●  Porta de escuta {port}" if port else "○  Aguardando porta de escuta"
        if not port and self.engine.preferences.strict_port:
            network = f"○  Sem escuta na porta {self.engine.preferences.port}"
        if self.engine.blocked:
            network = "⏸  Rede bloqueada · aguardando adaptador da VPN"
        elif self.engine.preferences.vpn:
            network += " · " + self.engine.preferences.vpn.partition("|")[2]
        self.network.setText(network)
        style = "color: #f5be72" if self.engine.blocked else ""
        if self.network.styleSheet() != style:
            self.network.setStyleSheet(style)
        if self.engine.notice:
            self.show_feedback(self.engine.notice)
            self.engine.notice = ""
        self.apply_filter()

    def apply_filter(self):
        selected = self.selected()
        position = self.filters.checkedId()
        self.list_title.setText(self.FILTERS[position])
        query = self.search.text().strip().casefold()
        groups = (
            self.items,
            [item for item in self.items if not item.paused and not item.done and not item.error
             and item.phase != "blocked"],
            [item for item in self.items if item.done],
            [item for item in self.items if item.paused or item.phase == "blocked"],
        )
        visible = [item for item in groups[position] if query in item.name.casefold()]
        self.model.update_rows(visible)
        if visible:
            self.stack.setCurrentIndex(0)
            if selected and not self.selected():
                self.select(selected.identifier)
        else:
            default = not self.items and position == 0 and not query
            self.empty_title.setText("Nenhuma transferência" if default else "Nenhum resultado")
            self.empty_hint.setText(
                "Arraste um arquivo .torrent para cá ou adicione um link magnet." if default
                else "Escolha outro filtro ou altere a busca para ver mais transferências."
            )
            self.stack.setCurrentIndex(1)
        self._update_actions()

    def selected(self):
        rows = self.table.selectionModel().selectedRows()
        return self.model.rows[rows[0].row()] if rows else None

    def select(self, identifier):
        for row, item in enumerate(self.model.rows):
            if item.identifier == identifier:
                self.table.selectRow(row)
                self.table.scrollTo(self.model.index(row, 0))
                return

    def _update_actions(self, *_):
        item = self.selected()
        self.pause_button.setEnabled(bool(item and item.available and not item.paused and not item.error))
        self.resume_button.setEnabled(bool(item and item.available and (item.paused or item.error)))
        self.open_button.setEnabled(bool(item and item.available))
        self.remove_button.setEnabled(bool(item))

    def show_feedback(self, message):
        self.feedback.setText(message)
        self.feedback.setToolTip(message)
        self.feedback_timer.start()

    def _added(self, identifier):
        self.filters.button(0).setChecked(True)
        self.search.clear()
        self.refresh(sample=False)
        self.select(identifier)
        self.show_feedback("Download adicionado")

    def choose_files(self):
        files, _ = QFileDialog.getOpenFileNames(self, "Adicionar arquivos .torrent", "", "Torrents (*.torrent)")
        self.add_files(files)

    def add_files(self, files):
        errors = []
        last = None
        for name in files:
            try:
                last = self.engine.add_file(Path(name))
            except (OSError, RuntimeError, ValueError) as error:
                errors.append(f"{Path(name).name} — {error}")
        if last:
            self._added(last)
        if errors:
            QMessageBox.warning(self, "Não foi possível adicionar os torrents", "\n".join(errors))

    def magnet_dialog(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Adicionar link magnet")
        dialog.setMinimumWidth(525)
        layout = QVBoxLayout(dialog)
        layout.addWidget(label("Link magnet"))
        field = QLineEdit(placeholderText="magnet:?xt=urn:btih:…")
        field.setAccessibleName("Link magnet")
        clipboard = QApplication.clipboard().text().strip()
        if clipboard.lower().startswith("magnet:?"):
            field.setText(clipboard)
            field.selectAll()
        layout.addWidget(field)
        controls = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        controls.button(QDialogButtonBox.StandardButton.Ok).setText("Adicionar")
        controls.button(QDialogButtonBox.StandardButton.Cancel).setText("Cancelar")
        controls.rejected.connect(dialog.reject)
        layout.addWidget(controls)

        def add():
            try:
                identifier = self.engine.add_magnet(field.text())
            except (OSError, RuntimeError, ValueError) as error:
                QMessageBox.warning(dialog, "Não foi possível adicionar o link", str(error))
                field.setFocus()
                return
            self._added(identifier)
            dialog.accept()

        controls.accepted.connect(add)
        field.setFocus()
        dialog.exec()

    def pause_selected(self, paused):
        item = self.selected()
        if item:
            try:
                self.engine.pause(item.identifier, paused)
                self.refresh(sample=False)
            except (RuntimeError, OSError) as error:
                QMessageBox.warning(self, "Não foi possível alterar o download", str(error))

    def remove_selected(self):
        item = self.selected()
        if item:
            try:
                self.engine.remove(item.identifier)
                self.refresh(sample=False)
                self.show_feedback("Transferência removida. Arquivos preservados.")
            except (RuntimeError, OSError) as error:
                QMessageBox.warning(self, "Não foi possível remover a transferência", str(error))

    def _open_folder(self, folder):
        try:
            folder.mkdir(parents=True, exist_ok=True)
            if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder))):
                raise OSError(f"O Explorador de Arquivos não abriu {folder}.")
        except OSError as error:
            QMessageBox.warning(self, "Não foi possível abrir a pasta", str(error))

    def activate_item(self, index):
        if index.column() == 7:
            item = self.model.rows[index.row()]
            if not self.engine.preferences.defender:
                self.show_feedback("Ative o Defender em Configurações → Segurança.")
            elif item.scan in ("finished", "failed"):
                self.engine.retry_scan(item.identifier)
                self.refresh(sample=False)
            else:
                self.show_feedback(SCANS[item.scan][1] or "A verificação começa ao concluir o download.")
            return
        self.open_selected()

    def open_selected(self):
        item = self.selected()
        if item and item.available:
            try:
                check_destination(item.folder)
            except (OSError, ValueError) as error:
                QMessageBox.warning(self, "Pasta indisponível", str(error))
                return
            warnings = [item.warning] if item.warning else []
            if item.scan in ("pending", "running", "failed"):
                warnings.append(SCANS[item.scan][1])
            if warnings:
                dialog = QMessageBox(self)
                dialog.setWindowTitle("Atenção ao abrir a pasta")
                dialog.setIcon(QMessageBox.Icon.Warning)
                dialog.setTextFormat(Qt.TextFormat.PlainText)
                dialog.setText("\n\n".join(warnings))
                proceed = dialog.addButton("Abrir pasta", QMessageBox.ButtonRole.AcceptRole)
                cancel = dialog.addButton("Cancelar", QMessageBox.ButtonRole.RejectRole)
                dialog.setDefaultButton(cancel)
                dialog.exec()
                if dialog.clickedButton() != proceed:
                    return
            self._open_folder(Path(item.folder))

    def open_downloads(self):
        self._open_folder(Path(self.engine.preferences.folder))

    def settings(self):
        dialog = SettingsDialog(self.engine.preferences, self)
        while dialog.exec() == QDialog.DialogCode.Accepted:
            try:
                self.engine.configure(dialog.preferences())
                self.refresh(sample=False)
            except (OSError, RuntimeError, ValueError) as error:
                QMessageBox.warning(dialog, "Não foi possível salvar as configurações", str(error))
            else:
                self.show_feedback("Configurações salvas")
                break

    def dragEnterEvent(self, event):
        if any(url.isLocalFile() and Path(url.toLocalFile()).suffix.lower() == ".torrent"
               for url in event.mimeData().urls()):
            event.acceptProposedAction()

    def dropEvent(self, event):
        files = [url.toLocalFile() for url in event.mimeData().urls()
                 if url.isLocalFile() and Path(url.toLocalFile()).suffix.lower() == ".torrent"]
        if files:
            event.acceptProposedAction()
            self.add_files(files)

    def closeEvent(self, event):
        self.timer.stop()
        self.engine.close()
        event.accept()


def main():
    app = QApplication([sys.argv[0]])
    app.setApplicationName("Fluxo")
    app.setFont(QFont("Segoe UI", 10))
    app.setStyle("Fusion")
    app.setStyleSheet(STYLE)
    state = Path(QStandardPaths.writableLocation(QStandardPaths.StandardLocation.AppLocalDataLocation))
    downloads = Path(QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DownloadLocation)) / "Fluxo"
    try:
        state.mkdir(parents=True, exist_ok=True)
        lock = QLockFile(str(state / "fluxo.lock"))
        lock.setStaleLockTime(0)
        if not lock.tryLock(0):
            QMessageBox.information(None, "Fluxo", "O Fluxo já está aberto ou a pasta de dados está indisponível.")
            return 1
        engine = Engine(state, downloads)
        window = MainWindow(engine, logo())
    except (OSError, RuntimeError, ValueError) as error:
        QMessageBox.critical(None, "Falha ao abrir o Fluxo", str(error))
        return 1
    window.show()
    if len(sys.argv) > 1:
        QTimer.singleShot(0, lambda: window.add_files(sys.argv[1:]))
    result = app.exec()
    lock.unlock()
    return result


if __name__ == "__main__":
    sys.exit(main())
