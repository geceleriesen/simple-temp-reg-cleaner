import os
import sys
import logging
from datetime import datetime
from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout,
                             QTreeWidget, QTreeWidgetItem, QTextBrowser,
                             QProgressBar, QToolBar, QSplitter, QMessageBox, QStyle,
                             QLabel)
from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QColor
from backend import UltimateModularBackend


class Worker(QThread):
    progress_signal = pyqtSignal(int, str)
    log_signal = pyqtSignal(str)
    scan_finished = pyqtSignal(dict, str)
    clean_finished = pyqtSignal()
    error_signal = pyqtSignal(str)

    def __init__(self, backend_instance, task="scan", clean_options=None):
        super().__init__()
        self.backend = backend_instance
        self.task = task
        self.clean_options = clean_options

        self.backend.ui_progress_callback = self.emit_progress
        self.backend.ui_log_callback = self.emit_log

    def emit_progress(self, percent, text):
        self.progress_signal.emit(percent, text)

    def emit_log(self, text):
        self.log_signal.emit(text)

    def run(self):
        try:
            if self.task == "scan_folders":
                results = self.backend.run_folder_scan()
                self.scan_finished.emit(results, "folders")

            elif self.task == "scan_registry":
                results = self.backend.run_registry_scan()
                self.scan_finished.emit(results, "registry")

            elif self.task == "clean":
                options = self.clean_options
                if options.get("browser"):
                    self.emit_progress(15, "Tarayıcılar temizleniyor...")
                    self.backend.clean_browser_cache()
                if options.get("system"):
                    self.emit_progress(35, "Sistem önbelleği temizleniyor...")
                    self.backend.clean_system_cache()
                if options.get("recycle_bin"):
                    self.emit_progress(55, "Çöp Kutusu boşaltılıyor...")
                    self.backend.empty_recycle_bin()
                if options.get("specific_files"):
                    self.emit_progress(75, "Gereksiz dosyalar siliniyor...")
                    self.backend.delete_specific_files(options["specific_files"])
                if options.get("registry_threats"):
                    self.emit_progress(90, "Kalıntı girdiler temizleniyor...")
                    for threat in options["registry_threats"]:
                        self.backend.delete_leftover_entry(threat)

                self.emit_progress(100, "Temizlik tamamlandı!")
                self.clean_finished.emit()

            elif self.task == "restore_point":
                self.backend.create_restore_point()
                self.clean_finished.emit()
        except Exception as e:
            self.error_signal.emit(str(e))


class SystemCleanerApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Sistem Bakım ve Optimizasyon Aracı")
        self.resize(1150, 720)
        self.worker = None

        self.setup_log_directory()

        self.backend = UltimateModularBackend(keep_older_than_days=15)
        self.setup_ui()
        self.apply_light_theme()
        self.check_admin_status()

    # ==========================================
    # Kurulum
    # ==========================================

    def setup_log_directory(self):
        self.log_dir = os.path.join(os.getcwd(), "Logs")
        if not os.path.exists(self.log_dir):
            os.makedirs(self.log_dir)
        log_file = os.path.join(self.log_dir, f"bakim_{datetime.now().strftime('%Y%m%d_%H%M')}.log")

        logger = logging.getLogger()
        logger.setLevel(logging.INFO)
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)

        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(logging.Formatter("%(asctime)s - %(message)s"))
        logger.addHandler(file_handler)
        self.current_log_path = log_file

    def check_admin_status(self):
        if not self.backend.is_admin():
            self.write_log(
                "UYARI: Uygulama Yönetici yetkisiyle çalışmıyor. Sistem önbelleği, "
                "Prefetch, Windows Update artıkları, HKLM registry anahtarları ve "
                "Geri Yükleme Noktası işlemleri kısıtlı ya da devre dışı olabilir."
            )
            self.admin_banner.setText(
                "⚠ Yönetici izni yok - bazı temizlik/registry işlemleri kısıtlı olabilir. "
                "Tam işlevsellik için uygulamayı 'Yönetici olarak çalıştır' ile başlatın."
            )
            self.admin_banner.setVisible(True)
        else:
            self.admin_banner.setVisible(False)

    def setup_ui(self):
        toolbar = QToolBar("Ana Araç Çubuğu")
        toolbar.setMovable(False)
        toolbar.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.addToolBar(toolbar)

        style = self.style()
        self.btn_scan_folders = toolbar.addAction(
            style.standardIcon(QStyle.StandardPixmap.SP_DirIcon), "Klasör & Temp Tara")
        self.btn_scan_registry = toolbar.addAction(
            style.standardIcon(QStyle.StandardPixmap.SP_ComputerIcon), "Registry Tara")
        self.btn_clean = toolbar.addAction(
            style.standardIcon(QStyle.StandardPixmap.SP_DialogApplyButton), "Seçilenleri Temizle")
        toolbar.addSeparator()
        self.btn_restore = toolbar.addAction(
            style.standardIcon(QStyle.StandardPixmap.SP_DriveHDIcon), "Geri Yükleme Noktası")
        self.btn_clear_logs = toolbar.addAction(
            style.standardIcon(QStyle.StandardPixmap.SP_TrashIcon), "Logları Sil")

        self.btn_scan_folders.triggered.connect(lambda: self.start_scan("scan_folders"))
        self.btn_scan_registry.triggered.connect(lambda: self.start_scan("scan_registry"))
        self.btn_clean.triggered.connect(self.start_clean)
        self.btn_restore.triggered.connect(self.start_restore_point)
        self.btn_clear_logs.triggered.connect(self.clear_logs)

        self.btn_clean.setEnabled(False)

        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        main_layout.setContentsMargins(10, 10, 10, 10)

        self.admin_banner = QLabel("")
        self.admin_banner.setObjectName("adminBanner")
        self.admin_banner.setWordWrap(True)
        self.admin_banner.setVisible(False)
        main_layout.addWidget(self.admin_banner)

        self.splitter = QSplitter(Qt.Orientation.Horizontal)
        main_layout.addWidget(self.splitter)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Bileşen / Dosya Adı", "Boyut / Durum"])
        self.tree.setColumnWidth(0, 380)
        self.tree.itemChanged.connect(self.handle_item_changed)
        self.splitter.addWidget(self.tree)

        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)
        right_layout.setContentsMargins(0, 0, 0, 0)

        self.log_console = QTextBrowser()
        self.log_console.setOpenExternalLinks(False)

        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(True)
        self.progress_bar.setFormat("%p% - Bekleniyor...")

        right_layout.addWidget(self.log_console)
        right_layout.addWidget(self.progress_bar)

        self.splitter.addWidget(right_panel)
        self.splitter.setSizes([480, 670])

    def apply_light_theme(self):
        light_stylesheet = """
            QMainWindow, QWidget {
                background-color: #F5F6F8;
                color: #2C3E50;
                font-family: 'Segoe UI', Arial, sans-serif;
            }
            QToolBar {
                background-color: #FFFFFF;
                border-bottom: 1px solid #DCDDE1;
                padding: 5px;
            }
            QToolButton {
                font-size: 13px;
                font-weight: 500;
                padding: 6px 12px;
                border-radius: 4px;
                margin-right: 5px;
            }
            QToolButton:hover {
                background-color: #E8F0FE;
                color: #1A73E8;
            }
            QToolButton:disabled {
                color: #B0B3B8;
            }
            #adminBanner {
                background-color: #FFF4E5;
                color: #8A5300;
                border: 1px solid #FFD9A0;
                border-radius: 5px;
                padding: 8px;
                font-size: 12px;
                font-weight: 500;
            }
            QTreeWidget {
                background-color: #FFFFFF;
                border: 1px solid #DCDDE1;
                border-radius: 5px;
                font-size: 13px;
            }
            QTreeWidget::item {
                padding: 4px;
            }
            QTreeWidget::item:hover {
                background-color: #F1F2F6;
            }
            QTextBrowser {
                background-color: #FFFFFF;
                border: 1px solid #DCDDE1;
                border-radius: 5px;
                font-size: 12px;
                padding: 6px;
            }
            QProgressBar {
                border: 1px solid #DCDDE1;
                border-radius: 4px;
                text-align: center;
                background-color: #FFFFFF;
                color: #2C3E50;
                font-weight: bold;
                height: 20px;
            }
            QProgressBar::chunk {
                background-color: #3498DB;
                border-radius: 3px;
            }
        """
        self.setStyleSheet(light_stylesheet)

    # ==========================================
    # Log / İlerleme
    # ==========================================

    def write_log(self, text):
        time_str = datetime.now().strftime("%H:%M:%S")
        self.log_console.append(f"<b>[{time_str}]</b> {text}")
        scrollbar = self.log_console.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())

    def update_progress(self, percent, text):
        self.progress_bar.setValue(percent)
        self.progress_bar.setFormat(f"%p% - {text}")

    def clear_logs(self):
        self.log_console.clear()
        handlers = logging.getLogger().handlers
        current_log_name = handlers[0].baseFilename if handlers else None
        deleted_count = 0
        for item in os.listdir(self.log_dir):
            item_path = os.path.join(self.log_dir, item)
            if current_log_name and os.path.abspath(item_path) == os.path.abspath(current_log_name):
                continue
            try:
                os.remove(item_path)
                deleted_count += 1
            except Exception:
                pass

        self.write_log(f"Log ekranı temizlendi. Eski log dosyaları ({deleted_count} adet) silindi.")
        QMessageBox.information(self, "Bilgi", "Loglar başarıyla temizlendi.")

    # ==========================================
    # Ağaç (Tree) Etkileşimi
    # ==========================================

    def handle_item_changed(self, item, column):
        if column != 0:
            return
        self.tree.blockSignals(True)
        check_state = item.checkState(0)

        for i in range(item.childCount()):
            child = item.child(i)
            # İnceleme amaçlı (silinemeyen) registry öğeleri her zaman
            # işaretsiz kalır; ebeveyn üzerinden de tetiklenemez.
            if not (child.flags() & Qt.ItemFlag.ItemIsUserCheckable):
                continue
            child.setCheckState(0, check_state)

        parent = item.parent()
        if parent:
            all_checked = True
            any_checked = False
            checkable_children = 0
            for i in range(parent.childCount()):
                child = parent.child(i)
                if not (child.flags() & Qt.ItemFlag.ItemIsUserCheckable):
                    continue
                checkable_children += 1
                state = child.checkState(0)
                if state == Qt.CheckState.Checked:
                    any_checked = True
                else:
                    all_checked = False

            if checkable_children == 0:
                pass
            elif all_checked:
                parent.setCheckState(0, Qt.CheckState.Checked)
            elif any_checked:
                parent.setCheckState(0, Qt.CheckState.PartiallyChecked)
            else:
                parent.setCheckState(0, Qt.CheckState.Unchecked)

        self.tree.blockSignals(False)

    # ==========================================
    # İşlem Başlatma (tek seferde tek worker garantisi)
    # ==========================================

    def _worker_busy(self):
        return self.worker is not None and self.worker.isRunning()

    def _set_controls_enabled(self, enabled):
        self.btn_scan_folders.setEnabled(enabled)
        self.btn_scan_registry.setEnabled(enabled)
        self.btn_restore.setEnabled(enabled)
        if enabled:
            self.btn_clean.setEnabled(self.tree.topLevelItemCount() > 0)
        else:
            self.btn_clean.setEnabled(False)

    def start_scan(self, task_name):
        if self._worker_busy():
            QMessageBox.warning(self, "Meşgul", "Zaten devam eden bir işlem var, lütfen bekleyin.")
            return

        self.tree.clear()
        self._set_controls_enabled(False)

        self.worker = Worker(self.backend, task=task_name)
        self.worker.progress_signal.connect(self.update_progress)
        self.worker.log_signal.connect(self.write_log)
        self.worker.scan_finished.connect(self.populate_tree)
        self.worker.error_signal.connect(self.on_worker_error)
        self.worker.start()

    def on_worker_error(self, message):
        self.write_log(f"HATA: {message}")
        QMessageBox.critical(self, "Hata", f"İşlem sırasında bir hata oluştu:\n{message}")
        self._set_controls_enabled(True)

    def populate_tree(self, scan_results, scan_type):
        self.tree.blockSignals(True)

        if scan_type == "folders":
            if scan_results.get("browser_cache_bytes", 0) > 0:
                mb_size = scan_results["browser_cache_bytes"] / (1024 * 1024)
                item = QTreeWidgetItem(self.tree, ["Tarayıcı Önbellekleri", f"{mb_size:.2f} MB"])
                item.setCheckState(0, Qt.CheckState.Checked)

            if scan_results.get("system_cache_bytes", 0) > 0:
                mb_size = scan_results["system_cache_bytes"] / (1024 * 1024)
                item = QTreeWidgetItem(self.tree, ["Windows & Sistem Önbelleği", f"{mb_size:.2f} MB"])
                item.setCheckState(0, Qt.CheckState.Checked)

            if scan_results.get("recycle_bin_bytes", 0) > 0:
                mb_size = scan_results["recycle_bin_bytes"] / (1024 * 1024)
                item = QTreeWidgetItem(self.tree, ["Geri Dönüşüm Kutusu (Tüm Sürücüler)", f"{mb_size:.2f} MB"])
                item.setCheckState(0, Qt.CheckState.Checked)

            unnecessary = scan_results.get("unnecessary_files", [])
            if unnecessary:
                junk_item = QTreeWidgetItem(
                    self.tree, ["Gereksiz Dosyalar (.tmp/.bak/.old/.log/.chk - yalnızca AppData)",
                                f"{len(unnecessary)} Adet"])
                junk_item.setCheckState(0, Qt.CheckState.Unchecked)
                for file in unnecessary:
                    mb = file["size_bytes"] / (1024 * 1024)
                    child = QTreeWidgetItem(junk_item, [file["name"], f"{mb:.2f} MB"])
                    child.setToolTip(0, file["path"])
                    child.setCheckState(0, Qt.CheckState.Unchecked)

            if not any([scan_results.get("browser_cache_bytes", 0),
                        scan_results.get("system_cache_bytes", 0),
                        scan_results.get("recycle_bin_bytes", 0),
                        unnecessary]):
                self.write_log("Klasör taramasında temizlenecek önemli bir şey bulunamadı.")

        elif scan_type == "registry":
            threats = scan_results.get("suspicious_registry", [])
            review = scan_results.get("review_registry", [])

            # Otomatik silinebilir kalıntıları KATEGORİYE göre grupla
            # (Başlangıç Kayıtları, Paylaşılan DLL, MUI Cache, Kaldırılmış
            # Program Kalıntıları, Başlangıç Klasörü Kalıntıları, vb.)
            by_category = {}
            for t in threats:
                by_category.setdefault(t.get("category", "Diğer Kalıntılar"), []).append(t)

            for category, items in by_category.items():
                cat_item = QTreeWidgetItem(self.tree, [category, f"{len(items)} Adet Bulundu"])
                cat_item.setCheckState(0, Qt.CheckState.Unchecked)
                for entry in items:
                    child = QTreeWidgetItem(cat_item, [entry["name"], entry.get("reason", "Geçersiz Kayıt")])
                    child.setToolTip(0, entry["path"])
                    child.setData(0, Qt.ItemDataRole.UserRole, entry)
                    child.setCheckState(0, Qt.CheckState.Unchecked)

            if review:
                review_root = QTreeWidgetItem(
                    self.tree, ["İncelenmesi Önerilen Girdiler (Otomatik Silinmez)",
                                f"{len(review)} Adet"])
                # Üst öğe işaretlenemez / tıklanamaz - yalnızca bilgi amaçlı.
                review_root.setFlags(review_root.flags() & ~Qt.ItemFlag.ItemIsUserCheckable)
                review_root.setForeground(0, QColor("#8A5300"))
                for entry in review:
                    child = QTreeWidgetItem(review_root, [entry["name"], entry.get("reason", "")])
                    child.setToolTip(
                        0, entry["path"] + "\n\nBu girdi otomatik olarak silinmez; yalnızca "
                                            "sizi bilgilendirmek amacıyla listelenmiştir. Bu "
                                            "yazılımı tanımıyorsanız kendiniz araştırıp Görev "
                                            "Yöneticisi > Başlangıç sekmesinden devre dışı "
                                            "bırakabilirsiniz.")
                    child.setFlags(child.flags() & ~Qt.ItemFlag.ItemIsUserCheckable)
                    child.setForeground(0, QColor("#8A5300"))

            if not threats and not review:
                self.write_log("Kayıt defteri başlangıç kalıntıları açısından tamamen temiz!")
            else:
                self.write_log(
                    f"Registry taramasında {len(threats)} otomatik temizlenebilir kalıntı, "
                    f"{len(review)} incelemeniz önerilen girdi bulundu."
                )

        self.tree.blockSignals(False)
        self.tree.expandAll()

        self._set_controls_enabled(True)

    # ==========================================
    # Temizleme
    # ==========================================

    def start_clean(self):
        if self._worker_busy():
            QMessageBox.warning(self, "Meşgul", "Zaten devam eden bir işlem var, lütfen bekleyin.")
            return

        options = {
            "browser": False, "system": False, "recycle_bin": False,
            "specific_files": [], "registry_threats": []
        }

        # Bu gruplar özel olarak ele alınır; geri kalan TÜM üst seviye
        # gruplar (Başlangıç Kayıtları, Paylaşılan DLL, MUI Cache,
        # Kaldırılmış Program Kalıntıları, Başlangıç Klasörü Kalıntıları,
        # vb.) otomatik olarak "kalıntı girdi" grubu sayılır - böylece yeni
        # bir kategori eklendiğinde burayı güncellemeye gerek kalmaz.
        SPECIAL_GROUPS = {"Tarayıcı Önbellekleri", "Windows & Sistem Önbelleği"}

        for i in range(self.tree.topLevelItemCount()):
            item = self.tree.topLevelItem(i)
            text = item.text(0)

            if "Tarayıcı" in text and item.checkState(0) != Qt.CheckState.Unchecked:
                options["browser"] = True
            elif "Sistem Önbelleği" in text and item.checkState(0) != Qt.CheckState.Unchecked:
                options["system"] = True
            elif "Geri Dönüşüm" in text and item.checkState(0) != Qt.CheckState.Unchecked:
                options["recycle_bin"] = True
            elif "Gereksiz Dosyalar" in text:
                for j in range(item.childCount()):
                    if item.child(j).checkState(0) == Qt.CheckState.Checked:
                        options["specific_files"].append(item.child(j).toolTip(0))
            elif "İncelenmesi Önerilen" in text:
                continue  # her zaman işaretlenemez, atla
            elif text not in SPECIAL_GROUPS:
                # Registry/kalıntı kategorisi (Başlangıç Kayıtları, Paylaşılan
                # DLL, MUI Cache, Kaldırılmış Program Kalıntıları, Başlangıç
                # Klasörü Kalıntıları, vb.)
                for j in range(item.childCount()):
                    if item.child(j).checkState(0) == Qt.CheckState.Checked:
                        options["registry_threats"].append(item.child(j).data(0, Qt.ItemDataRole.UserRole))

        if not any([options["browser"], options["system"], options["recycle_bin"],
                    options["specific_files"], options["registry_threats"]]):
            QMessageBox.information(self, "Bilgi", "Temizlemek için hiçbir öğe seçilmedi.")
            return

        confirm = QMessageBox.question(
            self, "Onay",
            "Seçilen öğeler kalıcı olarak silinecek. Devam etmek istiyor musunuz?\n\n"
            "İpucu: Önce 'Geri Yükleme Noktası' oluşturmanız önerilir.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return

        self._set_controls_enabled(False)

        self.worker = Worker(self.backend, task="clean", clean_options=options)
        self.worker.progress_signal.connect(self.update_progress)
        self.worker.log_signal.connect(self.write_log)
        self.worker.clean_finished.connect(self.on_clean_finished)
        self.worker.error_signal.connect(self.on_worker_error)
        self.worker.start()

    def start_restore_point(self):
        if self._worker_busy():
            QMessageBox.warning(self, "Meşgul", "Zaten devam eden bir işlem var, lütfen bekleyin.")
            return

        self._set_controls_enabled(False)

        self.worker = Worker(self.backend, task="restore_point")
        self.worker.progress_signal.connect(self.update_progress)
        self.worker.log_signal.connect(self.write_log)
        self.worker.clean_finished.connect(self.on_clean_finished)
        self.worker.error_signal.connect(self.on_worker_error)
        self.worker.start()

    def on_clean_finished(self):
        self.tree.clear()
        self.update_progress(100, "İşlem bitti.")
        self._set_controls_enabled(True)

    # ==========================================
    # Kapanış
    # ==========================================

    def closeEvent(self, event):
        if self._worker_busy():
            confirm = QMessageBox.question(
                self, "İşlem Devam Ediyor",
                "Bir işlem hala devam ediyor. Yine de çıkmak istiyor musunuz?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if confirm != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            self.worker.terminate()
            self.worker.wait(2000)
        event.accept()


if __name__ == "__main__":
    if sys.platform != "win32":
        print("Bu araç yalnızca Windows üzerinde çalışacak şekilde tasarlanmıştır.")
        sys.exit(1)

    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    window = SystemCleanerApp()
    window.show()
    sys.exit(app.exec())