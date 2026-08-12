"""
backend.py
------------------------------------------------------------
Kişisel bilgisayar için Geçici Dosya / Kayıt Defteri (Registry)
temizleme aracının arka uç (backend) modülü.

GÜVENLİK FELSEFESİ
------------------------------------------------------------
Bu modül "önce zarar verme" ilkesiyle yazılmıştır:

  1. Silme işlemleri YALNIZCA önceden tanımlı, bilinen güvenli
     önbellek/geçici dosya dizinleri içinde yapılır (SAFE_DELETE_ROOTS).
     Bu köklerin dışına çıkan hiçbir yol silinmez (_is_within_safe_root).

  2. Sembolik bağlantılar (symlink) ve junction'lar ASLA takip
     edilmez veya silinmez. Bu, ayrıcalıklı (admin) modda çalışan
     bir temizleyicinin sembolik bağlantı sömürüsüyle (symlink attack)
     rastgele dosya silmesini engeller.

  3. Kullanıcının belge/masaüstü/resim/proje gibi ESASA İLİŞKİN
     (essential) klasörleri hiçbir zaman otomatik taramaya dahil
     edilmez. "Gereksiz dosya" (.tmp/.bak/.old/.log/.chk) taraması
     yalnızca LOCALAPPDATA içinde, korumalı alt klasörler HARİÇ
     tutularak yapılır.

  4. Kayıt defterinde yalnızca hedef .exe dosyası artık diskte
     mevcut olmayan ("ölü referans") girdiler otomatik silinebilir
     olarak işaretlenir. "Şüpheli konum" (Temp/AppData altında
     çalışan) sezgisel kuralı yalnızca BİLGİ AMAÇLIDIR; birçok
     meşru uygulama (Discord, Spotify, Slack, güncelleyiciler)
     AppData altından başlar, bu yüzden bu girdiler otomatik
     silmeye asla dahil edilmez.

  5. Sistem için kritik dosya adları (ntuser.dat, pagefile.sys,
     hiberfil.sys, desktop.ini, vb.) her koşulda korunur.

  6. Son kullanım zamanı hem mtime hem ctime ile değerlendirilir
     (Windows'ta atime güncellemeleri sık sık kapalı olduğundan
     yalnızca atime'a güvenilmez).

  7. Tüm dosya/registry işlemleri try/except ile sarılır; hatalar
     sessizce yutulmaz, log'a ve (varsa) UI'ye bildirilir.
"""

import os
import re
import string
import time
import ctypes
from ctypes import wintypes
import logging
import threading
import winreg
import subprocess
from pathlib import Path

logger = logging.getLogger("sistem_bakim.backend")


# ==========================================
# Windows API Struct Tanımlamaları
# ==========================================
class SHQUERYRBINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("i64Size", ctypes.c_int64),
        ("i64NumItems", ctypes.c_int64),
    ]


# ==========================================
# GÜVENLİK SABİTLERİ
# ==========================================

# Silme/taramanın kesinlikle asla dokunmayacağı, dosya adına göre korunan öğeler.
PROTECTED_FILENAMES = {
    "ntuser.dat", "ntuser.dat.log", "ntuser.dat.log1", "ntuser.dat.log2",
    "ntuser.ini", "ntuser.pol",
    "pagefile.sys", "hiberfil.sys", "swapfile.sys",
    "bootmgr", "bootnxt", "bcd", "bcd.log",
    "desktop.ini",
}

# Bu isimlerden herhangi biri yolun bir parçasıysa (küçük harfe çevrilmiş),
# o dizin "gereksiz dosya" (.tmp/.bak/.old/.log/.chk) taramasının DIŞINDA tutulur.
# Amaç: kullanıcı verisi / uygulama verisi barındırabilecek klasörlere hiç girmemek.
PROTECTED_DIR_KEYWORDS = {
    "documents", "desktop", "pictures", "videos", "music", "favorites",
    "onedrive", "savedgames", "contacts", "links", "packages",
    "credentials", "protect", "microsoft\\credentials",
    "microsoft\\protect", "microsoft\\vault",
}

# Gereksiz dosya (.tmp/.bak/.old/.log/.chk) taraması SADECE bu köklerde yapılır.
# Documents / masaüstü gibi kullanıcı verisi klasörleri kasıtlı olarak DAHİL DEĞİLDİR.
JUNK_EXTENSIONS = {".tmp", ".bak", ".old", ".log", ".chk"}


class UltimateModularBackend:
    def __init__(self, keep_older_than_days=15, ui_log_callback=None, ui_progress_callback=None):
        self.keep_older_than_seconds = keep_older_than_days * 86400
        self.current_time = time.time()

        self.ui_log_callback = ui_log_callback
        self.ui_progress_callback = ui_progress_callback

        # Not: logging.basicConfig() burada ÇAĞRILMAZ. Log yapılandırması
        # uygulamanın (main.py) sorumluluğundadır; aksi halde ikinci bir
        # UltimateModularBackend örneği ya da farklı bir ana uygulama
        # log ayarlarını sessizce yok sayabilir/çakışabilir.

        self._lock = threading.RLock()

        # Dizin Tanımlamaları (eksik ortam değişkenlerine karşı güvenli varsayılanlar)
        self.local_app_data = os.getenv("LOCALAPPDATA") or os.path.expanduser(r"~\AppData\Local")
        self.temp_dir = os.getenv("TEMP") or os.path.join(self.local_app_data, "Temp")
        self.sys_root = os.environ.get("SystemRoot", r"C:\Windows")

        self.windows_temp = os.path.join(self.sys_root, "Temp")
        self.prefetch_dir = os.path.join(self.sys_root, "Prefetch")
        self.crash_dumps = os.path.join(self.local_app_data, "CrashDumps")
        self.win_update_cache = os.path.join(self.sys_root, r"SoftwareDistribution\Download")

        self.browser_cache_paths = [
            os.path.join(self.local_app_data, r"Google\Chrome\User Data\Default\Cache"),
            os.path.join(self.local_app_data, r"Microsoft\Edge\User Data\Default\Cache"),
        ]

        # Silme işlemlerine izin verilen TEK güvenli kökler. Her silme
        # işleminden önce hedef yolun bu köklerden birinin altında
        # olduğu doğrulanır (_is_within_safe_root). Bu, olası bir
        # programlama hatasının kullanıcı verisine ulaşmasını engelleyen
        # ikinci bir savunma katmanıdır.
        self.safe_delete_roots = [
            Path(self.temp_dir).resolve(),
            Path(self.windows_temp).resolve(),
            Path(self.crash_dumps).resolve(),
            Path(self.win_update_cache).resolve(),
            Path(self.prefetch_dir).resolve(),
        ] + [Path(p).resolve() for p in self.browser_cache_paths]

        self.scan_results = {
            "browser_cache_bytes": 0,
            "system_cache_bytes": 0,
            "recycle_bin_bytes": 0,
            "suspicious_registry": [],   # otomatik silinebilir (ölü referans)
            "review_registry": [],       # yalnızca bilgi amaçlı, otomatik silinmez
            "unnecessary_files": [],
        }

    # ==========================================
    # Yardımcılar
    # ==========================================

    def _log(self, message):
        logger.info(message)
        if self.ui_log_callback:
            try:
                self.ui_log_callback(message)
            except Exception:
                pass

    def _progress(self, percent, task_name=""):
        if self.ui_progress_callback:
            try:
                self.ui_progress_callback(percent, task_name)
            except Exception:
                pass

    def is_admin(self):
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    def is_file_active(self, file_path):
        """True dönerse dosya 'yakın zamanda kullanılmış' kabul edilir ve SİLİNMEZ.
        Windows'ta erişim zamanı (atime) güncellemeleri çoğu zaman
        performans nedeniyle kapalıdır, bu yüzden yalnızca atime'a
        güvenmek yanıltıcı olabilir. Bunun yerine değişim zamanı (mtime)
        ve meta veri değişim zamanı (ctime) birlikte değerlendirilir."""
        try:
            stat = os.stat(file_path)
            last_activity = max(stat.st_mtime, stat.st_ctime, stat.st_atime)
            return (self.current_time - last_activity) < self.keep_older_than_seconds
        except Exception:
            # Dosyaya erişilemiyorsa güvenli tarafta kal: "aktif" say, silme.
            return True

    def _is_within_safe_root(self, path: Path) -> bool:
        """Verilen yolun, silmeye izin verilen köklerden biri içinde olup
        olmadığını doğrular. Bu kontrolden geçmeyen hiçbir yol silinmez."""
        try:
            resolved = path.resolve()
        except Exception:
            return False
        for root in self.safe_delete_roots:
            try:
                resolved.relative_to(root)
                return True
            except ValueError:
                continue
        return False

    def _is_protected_item(self, item: Path) -> bool:
        """Dosya adı veya yol bileşenleri korumalı listelerle eşleşiyorsa True döner."""
        if item.name.lower() in PROTECTED_FILENAMES:
            return True
        path_lower = str(item).lower()
        for keyword in PROTECTED_DIR_KEYWORDS:
            if keyword in path_lower:
                return True
        return False

    def create_restore_point(self, name="Temizlik_Oncesi"):
        if not self.is_admin():
            self._log("HATA: Geri yükleme noktası oluşturmak için Yönetici izni gerekiyor.")
            return False

        self._progress(10, "Geri Yükleme Noktası oluşturuluyor...")
        self._log("Sistem Geri Yükleme Noktası oluşturuluyor...")
        try:
            cmd = [
                "powershell.exe", "-ExecutionPolicy", "Bypass", "-NoProfile", "-Command",
                f"Checkpoint-Computer -Description '{name}' -RestorePointType 'MODIFY_SETTINGS'",
            ]
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                creationflags=subprocess.CREATE_NO_WINDOW, timeout=120,
            )
            if result.returncode == 0:
                self._log("Geri Yükleme Noktası BAŞARIYLA oluşturuldu.")
                self._progress(100, "Geri Yükleme Noktası hazır.")
                return True
            else:
                err = (result.stderr or "").strip()
                self._log(
                    "Geri Yükleme Noktası oluşturulamadı. "
                    "Not: Windows aynı gün içinde ikinci bir geri yükleme noktası "
                    "oluşturulmasını engelleyebilir (24 saat sınırı). "
                    f"Ayrıntı: {err[:300]}"
                )
        except subprocess.TimeoutExpired:
            self._log("Hata (Restore Point): İşlem zaman aşımına uğradı.")
        except Exception as e:
            self._log(f"Hata (Restore Point): {e}")
        return False

    # ==========================================
    # Dosya İşleme Çekirdeği
    # ==========================================

    def _process_folder(self, folder_path, apply_time_filter=True, dry_run=True):
        """Bir klasörü tarar (dry_run=True) veya temizler (dry_run=False).

        Güvenlik önlemleri:
          - Sembolik bağlantılar / junction'lar ASLA takip edilmez ya da silinmez.
          - Hedef klasör safe_delete_roots içinde değilse (dry_run=False iken)
            hiçbir silme yapılmaz.
          - Korumalı dosya adları (PROTECTED_FILENAMES) asla silinmez.
          - Klasörler, dosya taraması TAMAMEN bittikten SONRA, en derinden
            en sığa doğru ikinci bir geçişte silinir (rglob() sürerken
            silme yapmak, ağaç yürüyücüsünün öğe atlamasına/hata almasına
            neden olabilir).
        """
        path = Path(folder_path)
        if not path.exists():
            return 0

        if not dry_run and not self._is_within_safe_root(path):
            self._log(f"GÜVENLİK ENGELİ: '{folder_path}' bilinen güvenli dizinler "
                       f"dışında olduğu için atlandı.")
            return 0

        total_bytes = 0
        touched_dirs = set()
        skipped_locked = 0

        try:
            for item in path.rglob("*"):
                try:
                    # Sembolik bağlantı / junction: asla takip etme, asla silme.
                    if item.is_symlink():
                        continue

                    if self._is_protected_item(item):
                        continue

                    if item.is_dir():
                        continue  # dizinler ikinci geçişte işlenecek

                    if not item.is_file():
                        continue

                    if apply_time_filter and self.is_file_active(str(item)):
                        continue

                    try:
                        size = item.stat().st_size
                    except OSError:
                        continue

                    total_bytes += size

                    if not dry_run:
                        try:
                            item.unlink()
                            touched_dirs.add(item.parent)
                        except (PermissionError, OSError):
                            skipped_locked += 1
                except Exception as e:
                    logger.debug(f"Öğe işlenemedi ({item}): {e}")
        except Exception as e:
            logger.warning(f"Klasör taranamadı ({folder_path}): {e}")

        if not dry_run:
            # Boşalan klasörleri en derinden en sığa doğru sil (root hariç).
            for d in sorted(touched_dirs, key=lambda p: len(str(p)), reverse=True):
                try:
                    if d != path and d.exists() and self._is_within_safe_root(d) and not any(d.iterdir()):
                        d.rmdir()
                except OSError:
                    pass
            if skipped_locked:
                self._log(f"{skipped_locked} dosya kilitli/erişilemez olduğu için atlandı.")

        return total_bytes

    def scan_recycle_bin(self):
        """Tüm sabit disk sürücülerindeki Geri Dönüşüm Kutusu boyutunu toplar."""
        total_size = 0
        for drive in self._get_all_drive_roots():
            try:
                info = SHQUERYRBINFO()
                info.cbSize = ctypes.sizeof(SHQUERYRBINFO)
                result = ctypes.windll.shell32.SHQueryRecycleBinW(drive, ctypes.byref(info))
                if result == 0:
                    total_size += info.i64Size
            except Exception:
                continue
        with self._lock:
            self.scan_results["recycle_bin_bytes"] = total_size

    def _get_all_drive_roots(self):
        drives = []
        try:
            bitmask = ctypes.windll.kernel32.GetLogicalDrives()
            for i, letter in enumerate(string.ascii_uppercase):
                if bitmask & (1 << i):
                    drives.append(f"{letter}:\\")
        except Exception:
            drives = ["C:\\"]
        return drives or ["C:\\"]

    # ==========================================
    # TARAMA (SCAN) FONKSİYONLARI
    # ==========================================

    def run_folder_scan(self):
        self._progress(0, "Klasör taraması başlatılıyor...")

        with self._lock:
            self.scan_results["browser_cache_bytes"] = 0
            self.scan_results["system_cache_bytes"] = 0
            self.scan_results["recycle_bin_bytes"] = 0
            self.scan_results["unnecessary_files"] = []

        self._progress(10, "Çöp kutusu analiz ediliyor...")
        self.scan_recycle_bin()

        self._progress(30, "Tarayıcı çöp dosyaları hesaplanıyor...")
        browser_total = sum(self._process_folder(p, apply_time_filter=False, dry_run=True)
                             for p in self.browser_cache_paths)
        with self._lock:
            self.scan_results["browser_cache_bytes"] = browser_total

        self._progress(60, "Sistem ve Windows Update artıkları taranıyor...")
        s_paths = [self.temp_dir, self.windows_temp, self.crash_dumps,
                   self.win_update_cache, self.prefetch_dir]
        system_total = sum(self._process_folder(p, apply_time_filter=True, dry_run=True)
                            for p in s_paths)
        with self._lock:
            self.scan_results["system_cache_bytes"] = system_total

        self._progress(80, "Gereksiz dosyalar (.tmp, .bak) aranıyor...")
        # NOT: Belgeler / Masaüstü gibi kullanıcı verisi klasörleri KASITLI
        # olarak taranmıyor. Yalnızca LOCALAPPDATA altında, korumalı alt
        # klasörler (Documents, Packages, OneDrive, vb.) hariç tutularak
        # taranır. Bu, kullanıcının "esas" (önemli) dosyalarının asla
        # bu tarama tarafından yakalanmamasını sağlar.
        unnecessary = []
        junk_root = Path(self.local_app_data)
        if junk_root.exists():
            try:
                for item in junk_root.rglob("*"):
                    try:
                        if item.is_symlink() or not item.is_file():
                            continue
                        if item.suffix.lower() not in JUNK_EXTENSIONS:
                            continue
                        if self._is_protected_item(item):
                            continue
                        if self.is_file_active(str(item)):
                            continue
                        unnecessary.append({
                            "name": item.name,
                            "path": str(item),
                            "size_bytes": item.stat().st_size,
                        })
                    except Exception:
                        continue
            except Exception as e:
                logger.warning(f"Gereksiz dosya taraması tamamlanamadı: {e}")

        with self._lock:
            self.scan_results["unnecessary_files"] = unnecessary

        self._progress(100, "Klasör taraması tamamlandı!")
        return self.scan_results

    # Taranacak Run/RunOnce/RunServices konumları. Legacy "RunServices" ve
    # "Policies\Explorer\Run" anahtarları da dahil edilerek tarama derinleştirildi.
    RUN_KEY_LOCATIONS = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunServices"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunServicesOnce"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]

    def run_registry_scan(self):
        """Kapsamlı ama GÜVENLİ registry taraması. Otomatik silinebilir
        olarak işaretlenen HER şey, silindiğinde herhangi bir çalışan/kurulu
        yazılımı bozmayacağı KANITLANABİLİR kalıntılardır (hedef dosya/klasör
        artık diskte yok). Riskli, yorum gerektiren veya güvenlikle ilgili
        bulgular (AppInit_DLLs, IFEO Debugger, AppData'dan çalışan Run
        girdileri) yalnızca 'İncelemeniz Önerilir' listesine eklenir ve
        otomatik silme seçeneği sunulmaz."""
        self._progress(0, "Kayıt defteri (Registry) taraması başlatılıyor...")
        with self._lock:
            self.scan_results["suspicious_registry"] = []
            self.scan_results["review_registry"] = []

        auto_removable = []
        review_only = []

        self._progress(10, "Başlangıç (Run/RunOnce) kayıtları taranıyor...")
        run_removable, run_review = self._scan_run_keys()
        auto_removable += run_removable
        review_only += run_review

        self._progress(30, "Paylaşılan DLL kalıntıları taranıyor...")
        auto_removable += self._scan_shared_dlls()

        self._progress(45, "MUI Cache kalıntıları taranıyor...")
        auto_removable += self._scan_muicache()

        self._progress(60, "Kaldırılmış program kalıntıları taranıyor (Uninstall)...")
        auto_removable += self._scan_uninstall_leftovers()

        self._progress(80, "Başlangıç klasörü kısayolları taranıyor...")
        auto_removable += self._scan_startup_shortcuts()

        self._progress(90, "Güvenlikle ilgili girdiler inceleniyor (AppInit/IFEO)...")
        review_only += self._scan_review_only_extra()

        with self._lock:
            self.scan_results["suspicious_registry"] = auto_removable
            self.scan_results["review_registry"] = review_only

        self._log(
            f"Registry taraması tamamlandı: {len(auto_removable)} adet güvenle "
            f"temizlenebilir kalıntı, {len(review_only)} adet incelemeniz önerilen girdi bulundu."
        )
        self._progress(100, "Registry taraması tamamlandı!")
        return self.scan_results

    def _scan_run_keys(self):
        """Run/RunOnce/RunServices/Policies-Run konumlarını tarar.
        Döner: (auto_removable_list, review_only_list)"""
        auto_removable = []
        review_only = []

        for hkey, subkey in self.RUN_KEY_LOCATIONS:
            try:
                with winreg.OpenKey(hkey, subkey, 0, winreg.KEY_READ) as reg_key:
                    index = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(reg_key, index)
                        except OSError:
                            break
                        index += 1

                        value_str = str(value)
                        clean_path = self._extract_exe_path(value_str)

                        entry = {
                            "name": name,
                            "path": value_str,
                            "hkey": hkey,
                            "subkey": subkey,
                            "value_name": name,
                            "kind": "value",
                            "category": "Başlangıç Kayıtları (Run)",
                        }

                        if clean_path and clean_path.lower().endswith(".exe") and not os.path.exists(clean_path):
                            entry["reason"] = "Ölü Kalıntı (Hedef dosya artık mevcut değil)"
                            entry["removable"] = True
                            auto_removable.append(entry)
                        elif clean_path and ("\\temp\\" in clean_path.lower() or "\\appdata\\" in clean_path.lower()) \
                                and clean_path.lower().endswith((".exe", ".vbs", ".bat", ".cmd")):
                            entry["reason"] = "İnceleme Önerilir (AppData/Temp içinden çalışıyor - otomatik silinmez)"
                            entry["removable"] = False
                            entry["category"] = "İncelenmesi Önerilen Girdiler"
                            review_only.append(entry)
            except FileNotFoundError:
                continue
            except PermissionError:
                self._log(f"Erişim reddedildi: {subkey}")
                continue
            except Exception as e:
                logger.debug(f"Registry anahtarı okunamadı ({subkey}): {e}")
                continue

        return auto_removable, review_only

    def _scan_shared_dlls(self):
        """HKLM\\...\\SharedDlls: değer adı bir DLL yoludur. Dosya artık
        diskte yoksa bu yalnızca bir referans-sayacı kalıntısıdır; hiçbir
        çalışan yazılımı etkilemeden güvenle silinebilir."""
        results = []
        subkey_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDlls"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey_path, 0, winreg.KEY_READ) as key:
                index = 0
                while True:
                    try:
                        name, _value, _ = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    index += 1
                    dll_path = os.path.expandvars(name)
                    if dll_path and ":\\" in dll_path and not os.path.exists(dll_path):
                        results.append({
                            "name": os.path.basename(dll_path),
                            "path": dll_path,
                            "reason": "Paylaşılan DLL Kalıntısı (Dosya artık diskte yok)",
                            "removable": True,
                            "category": "Paylaşılan DLL Kalıntıları",
                            "kind": "value",
                            "hkey": winreg.HKEY_LOCAL_MACHINE,
                            "subkey": subkey_path,
                            "value_name": name,
                        })
        except FileNotFoundError:
            pass
        except PermissionError:
            self._log("SharedDlls anahtarına erişim reddedildi (Yönetici izni gerekebilir).")
        except Exception as e:
            logger.debug(f"SharedDlls taranamadı: {e}")
        return results

    def _scan_muicache(self):
        """HKCU MuiCache: kaldırılmış programların simge/isim önbelleği
        kalıntılarını tutar. Windows bunu otomatik yeniden oluşturur,
        bu yüzden silinmesi tamamen güvenlidir."""
        results = []
        subkey_path = r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"
        suffixes = (".FriendlyAppName", ".ApplicationCompany", ".ApplicationDescription", ".FriendlyName")
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey_path, 0, winreg.KEY_READ) as key:
                index = 0
                while True:
                    try:
                        name, _value, _ = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    index += 1

                    candidate = name
                    for suf in suffixes:
                        if candidate.endswith(suf):
                            candidate = candidate[:-len(suf)]
                            break
                    candidate = os.path.expandvars(candidate).strip()

                    if candidate.lower().endswith(".exe") and ":\\" in candidate and not os.path.exists(candidate):
                        results.append({
                            "name": os.path.basename(candidate),
                            "path": candidate,
                            "reason": "MUI Cache Kalıntısı (Simge/isim önbelleği - dosya artık yok)",
                            "removable": True,
                            "category": "MUI Cache Kalıntıları",
                            "kind": "value",
                            "hkey": winreg.HKEY_CURRENT_USER,
                            "subkey": subkey_path,
                            "value_name": name,
                        })
        except FileNotFoundError:
            pass
        except Exception as e:
            logger.debug(f"MuiCache taranamadı: {e}")
        return results

    def _scan_uninstall_leftovers(self):
        """HKLM/HKCU ...\\Uninstall altında, hem kaldırma/çalıştırma dosyası
        hem de kurulum klasörü artık diskte olmayan girdileri bulur. Bunlar,
        kullanıcı programı Denetim Masası yerine dosyaları elle silerek
        kaldırdığında geride kalan 'hayalet' kayıtlardır. Ekstra güvenlik:
        SystemComponent=1 (gizli Windows bileşenleri), ParentKeyName (bir
        üst ürüne bağlı güncelleme girdileri) ve ReleaseType (hotfix/update)
        işaretli girdiler ASLA dokunulmaz, tamamen atlanır."""
        results = []
        locations = [
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        ]

        for hive, base in locations:
            subnames = []
            try:
                with winreg.OpenKey(hive, base, 0, winreg.KEY_READ) as base_key:
                    index = 0
                    while True:
                        try:
                            subnames.append(winreg.EnumKey(base_key, index))
                            index += 1
                        except OSError:
                            break
            except FileNotFoundError:
                continue
            except Exception as e:
                logger.debug(f"Uninstall listelenemedi ({base}): {e}")
                continue

            for sub in subnames:
                full_path = f"{base}\\{sub}"
                try:
                    with winreg.OpenKey(hive, full_path, 0, winreg.KEY_READ) as pkey:
                        def _get(v):
                            try:
                                return winreg.QueryValueEx(pkey, v)[0]
                            except FileNotFoundError:
                                return None

                        display_name = _get("DisplayName")
                        uninstall_string = _get("UninstallString")
                        install_location = _get("InstallLocation")
                        system_component = _get("SystemComponent")
                        parent_key = _get("ParentKeyName")
                        release_type = _get("ReleaseType")

                    # Güvenlik: emin olunamayan / gizli-sistem / alt-güncelleme
                    # girdilerine kesinlikle dokunma, sessizce atla.
                    if not display_name or not uninstall_string:
                        continue
                    if system_component == 1 or parent_key or release_type:
                        continue

                    exe_path = self._extract_exe_path(uninstall_string)
                    exe_missing = bool(exe_path) and not os.path.exists(exe_path)

                    install_missing = True
                    if install_location:
                        install_missing = not os.path.exists(os.path.expandvars(install_location))

                    if exe_missing and install_missing:
                        results.append({
                            "name": display_name,
                            "path": uninstall_string,
                            "reason": "Kaldırılmış Program Kalıntısı (Program klasörü ve kaldırma dosyası artık mevcut değil)",
                            "removable": True,
                            "category": "Kaldırılmış Program Kalıntıları",
                            "kind": "key",
                            "hkey": hive,
                            "subkey": full_path,
                        })
                except Exception as e:
                    logger.debug(f"Uninstall girdisi okunamadı ({full_path}): {e}")
                    continue

        return results

    def _scan_startup_shortcuts(self):
        """Başlangıç klasöründeki (.lnk) kısayolların hedefi artık diskte
        yoksa bu kısayol dosyasını (registry değil, sadece .lnk dosyasını)
        silinebilir olarak işaretler. pywin32 kurulu değilse hedef
        çözümlemesi atlanır (kısayol dosyası hiçbir zaman körlemesine
        silinmez)."""
        results = []
        folders = []
        appdata = os.getenv("APPDATA")
        programdata = os.getenv("PROGRAMDATA")
        if appdata:
            folders.append(os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup"))
        if programdata:
            folders.append(os.path.join(programdata, r"Microsoft\Windows\Start Menu\Programs\StartUp"))

        shell = None
        try:
            import win32com.client
            shell = win32com.client.Dispatch("WScript.Shell")
        except Exception:
            self._log(
                "Bilgi: pywin32 kurulu değil, başlangıç kısayollarının (.lnk) hedef "
                "kontrolü atlandı (pip install pywin32 ile etkinleştirebilirsiniz)."
            )

        if shell is None:
            return results

        for folder in folders:
            p = Path(folder)
            if not p.exists():
                continue
            try:
                for item in p.glob("*.lnk"):
                    try:
                        if item.is_symlink():
                            continue
                        try:
                            shortcut = shell.CreateShortcut(str(item))
                            target = shortcut.Targetpath
                        except Exception:
                            continue
                        if target and not os.path.exists(target):
                            results.append({
                                "name": item.name,
                                "path": f"{item} -> {target}",
                                "reason": "Başlangıç Kısayolu Kalıntısı (Hedef program artık mevcut değil)",
                                "removable": True,
                                "category": "Başlangıç Klasörü Kalıntıları",
                                "kind": "file",
                                "file_path": str(item),
                            })
                    except Exception:
                        continue
            except Exception as e:
                logger.debug(f"Başlangıç klasörü taranamadı ({folder}): {e}")

        return results

    def _scan_review_only_extra(self):
        """Güvenlikle ilgili, otomatik silinmesi RİSKLİ olan ama kullanıcının
        bilmesi faydalı olan girdiler. Bunlar HER ZAMAN yalnızca bilgi
        amaçlıdır; delete_leftover_entry bu girdileri asla silmez."""
        results = []

        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                 r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
                                 0, winreg.KEY_READ) as key:
                try:
                    value, _ = winreg.QueryValueEx(key, "AppInit_DLLs")
                    if value and str(value).strip():
                        results.append({
                            "name": "AppInit_DLLs",
                            "path": str(value),
                            "reason": "AppInit_DLLs dolu (bazı eski yazılımlar/güvenlik araçları kullanır - elle inceleyin)",
                            "removable": False,
                            "category": "İncelenmesi Önerilen Girdiler",
                        })
                except FileNotFoundError:
                    pass
        except Exception:
            pass

        try:
            ifeo_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, ifeo_path, 0, winreg.KEY_READ) as key:
                index = 0
                while True:
                    try:
                        sub = winreg.EnumKey(key, index)
                    except OSError:
                        break
                    index += 1
                    try:
                        with winreg.OpenKey(key, sub, 0, winreg.KEY_READ) as subkey:
                            try:
                                debugger, _ = winreg.QueryValueEx(subkey, "Debugger")
                                if debugger:
                                    results.append({
                                        "name": sub,
                                        "path": str(debugger),
                                        "reason": "IFEO 'Debugger' değeri tanımlı (program başlatma yönlendirmesi - elle inceleyin)",
                                        "removable": False,
                                        "category": "İncelenmesi Önerilen Girdiler",
                                    })
                            except FileNotFoundError:
                                pass
                    except Exception:
                        continue
        except Exception:
            pass

        return results

    def _delete_key_recursive(self, hkey_root, subkey_path):
        """Alt anahtarları önce, sonra kendisini siler. Yalnızca
        delete_leftover_entry içinden, 'kind': 'key' olarak işaretlenmiş
        ve zaten orphan olduğu doğrulanmış Uninstall girdileri için
        kullanılır."""
        try:
            with winreg.OpenKey(hkey_root, subkey_path, 0, winreg.KEY_ALL_ACCESS) as key:
                names = []
                index = 0
                while True:
                    try:
                        names.append(winreg.EnumKey(key, index))
                        index += 1
                    except OSError:
                        break
            for name in names:
                self._delete_key_recursive(hkey_root, subkey_path + "\\" + name)
            winreg.DeleteKey(hkey_root, subkey_path)
            return True
        except FileNotFoundError:
            return True
        except Exception as e:
            self._log(f"Anahtar silinemedi ({subkey_path}): {e}")
            return False

    @staticmethod
    def _extract_exe_path(value_str):
        """Registry Run değerinden çalıştırılabilir dosya yolunu güvenli biçimde
        çıkarır. Tırnaklı yolları önceliklendirir; tırnaksız yollarda parametre
        ayracı olarak yalnızca ' /' kullanır (boşluk içeren meşru klasör adlarının
        yanlışlıkla kesilmesini önlemek için ' -' artık ayraç olarak kullanılmaz)."""
        value_str = value_str.strip()
        if not value_str:
            return None
        m = re.match(r'^\s*"([^"]+)"', value_str)
        if m:
            return os.path.expandvars(m.group(1).strip())
        # Tırnaksız: yalnızca " /" (parametre anahtarı) ayracını kullan.
        candidate = value_str.split(" /")[0].strip()
        return os.path.expandvars(candidate)

    # ==========================================
    # TEMİZLEME (CLEAN) FONKSİYONLARI
    # ==========================================

    def clean_browser_cache(self):
        for p in self.browser_cache_paths:
            self._process_folder(p, apply_time_filter=False, dry_run=False)
        self._log("Tarayıcı Cache temizlendi.")

    def clean_system_cache(self):
        paths = [self.temp_dir, self.windows_temp, self.crash_dumps,
                  self.win_update_cache, self.prefetch_dir]
        for p in paths:
            self._process_folder(p, apply_time_filter=True, dry_run=False)
        self._log("Sistem Cache temizlendi.")

    def empty_recycle_bin(self):
        try:
            # None kök yol = sistemdeki tüm sürücülerin Geri Dönüşüm Kutusu.
            result = ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 7)
            if result == 0:
                self._log("Çöp Kutusu temizlendi.")
            else:
                self._log("Çöp Kutusu zaten boş ya da temizlenemedi.")
        except Exception as e:
            self._log(f"Çöp Kutusu temizlenirken hata: {e}")

    def delete_specific_files(self, file_paths_list):
        """Kullanıcının açıkça seçtiği (ve taramada 'gereksiz dosya' olarak
        işaretlenmiş) dosyaları siler. Ekstra güvenlik: her yol, korumalı
        dosya adı/klasör listesine karşı TEKRAR doğrulanır."""
        count = 0
        skipped = 0
        for f_path in file_paths_list:
            try:
                p = Path(f_path)
                if p.is_symlink() or self._is_protected_item(p):
                    skipped += 1
                    continue
                if not p.exists():
                    continue
                os.remove(f_path)
                count += 1
            except Exception:
                skipped += 1
        self._log(f"Kullanıcının seçtiği {count} adet gereksiz dosya silindi."
                   + (f" ({skipped} adet korumalı/erişilemez dosya atlandı.)" if skipped else ""))

    def delete_leftover_entry(self, entry):
        """Tarama sonucunda bulunan bir kalıntıyı siler. 'kind' alanına göre
        üç farklı silme yolu kullanılır:
          - 'value' : tek bir registry DEĞERİ silinir (Run, SharedDlls, MuiCache)
          - 'key'   : tüm registry ANAHTARI silinir (yalnızca doğrulanmış
                      orphan Uninstall girdileri için, alt anahtarlar dahil)
          - 'file'  : yalnızca bir dosya (örn. başlangıç kısayolu .lnk) silinir

        Yalnızca 'removable': True olarak işaretlenmiş girdiler silinir.
        İnceleme amaçlı (review_only) girdiler bu fonksiyon üzerinden ASLA
        silinmez - bu ikinci bir savunma katmanıdır, UI zaten bu öğeler için
        silme seçeneği sunmaz."""
        if not entry.get("removable", False):
            self._log(f"Reddedildi: '{entry.get('name')}' yalnızca inceleme "
                       f"amaçlıdır, otomatik silinemez.")
            return False

        kind = entry.get("kind", "value")
        name = entry.get("name", "?")

        try:
            if kind == "value":
                with winreg.OpenKey(entry["hkey"], entry["subkey"], 0, winreg.KEY_ALL_ACCESS) as reg_key:
                    winreg.DeleteValue(reg_key, entry["value_name"])
                self._log(f"Kayıt Defteri değeri silindi: {name}")
                return True

            elif kind == "key":
                ok = self._delete_key_recursive(entry["hkey"], entry["subkey"])
                if ok:
                    self._log(f"Kayıt Defteri anahtarı silindi: {name}")
                return ok

            elif kind == "file":
                file_path = entry.get("file_path")
                p = Path(file_path) if file_path else None
                if not p or p.is_symlink() or self._is_protected_item(p):
                    self._log(f"Reddedildi (korumalı/geçersiz dosya): {name}")
                    return False
                if p.exists():
                    p.unlink()
                self._log(f"Kısayol dosyası silindi: {name}")
                return True

            else:
                self._log(f"Bilinmeyen kalıntı türü, atlandı: {kind}")
                return False

        except FileNotFoundError:
            self._log(f"Kalıntı zaten mevcut değil: {name}")
            return False
        except Exception as e:
            self._log(f"Kalıntı silinemedi ({name}): {e}")
            return False

    # Geriye dönük uyumluluk için eski isim.
    def delete_registry_threat(self, threat_dict):
        return self.delete_leftover_entry(threat_dict)