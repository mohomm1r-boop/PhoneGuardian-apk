import os, sys, time, socket, threading

from kivy.app import App
from kivy.clock import Clock
from kivy.uix.label import Label

from android.storage import app_storage_path
from android.runnable import run_on_ui_thread
from jnius import autoclass

# App private folder = HOME (config, quarantine, journals live here)
os.environ["HOME"] = app_storage_path()
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

PythonActivity = autoclass("org.kivy.android.PythonActivity")
activity = PythonActivity.mActivity
Environment = autoclass("android.os.Environment")
WebView = autoclass("android.webkit.WebView")
WebViewClient = autoclass("android.webkit.WebViewClient")


def has_all_files():
    try:
        return bool(Environment.isExternalStorageManager())
    except Exception:
        return True  # old Android: normal permissions are enough


def ask_all_files():
    Intent = autoclass("android.content.Intent")
    Settings = autoclass("android.provider.Settings")
    Uri = autoclass("android.net.Uri")
    i = Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION)
    i.setData(Uri.parse("package:" + activity.getPackageName()))
    activity.startActivity(i)


def android_apps(prog):
    """Installed-apps audit through the real Android API (no adb needed)."""
    import guardian as g
    PM = activity.getPackageManager()
    pkgs = PM.getInstalledPackages(4096)  # GET_PERMISSIONS
    items = []
    n = pkgs.size()
    for i in range(n):
        p = pkgs.get(i)
        ai = p.applicationInfo
        if ai.flags & 1:  # system app
            continue
        name = p.packageName
        prog(int(90 * i / max(1, n)), name)
        perms = []
        try:
            rp, rf = p.requestedPermissions, p.requestedPermissionsFlags
            if rp:
                for j in range(len(rp)):
                    if rf[j] & 2:  # granted
                        perms.append(str(rp[j]).split(".")[-1])
        except Exception:
            pass
        why = [x for x in perms if x in g.PERM_W]
        score = sum(g.PERM_W.get(x, 0) for x in why)
        label = str(PM.getApplicationLabel(ai).toString())
        if g.RISKY_NAME.search(name) or g.RISKY_NAME.search(label):
            score += 10
            why.append("Name looks like cleaner/booster/spy type")
        items.append({"pkg": f"{label} ({name})", "apk": "", "perms": perms,
                      "score": min(100, score), "why": why})
    items.sort(key=lambda r: -r["score"])
    return {"items": items, "perms_available": True}


@run_on_ui_thread
def show_webview(url):
    wv = WebView(activity)
    s = wv.getSettings()
    s.setJavaScriptEnabled(True)
    s.setDomStorageEnabled(True)
    wv.setWebViewClient(WebViewClient())
    activity.setContentView(wv)
    wv.loadUrl(url)


class GuardianApp(App):
    def build(self):
        self.lbl = Label(text="PhoneGuardian\n\nAllow 'All files access' in the settings screen that opens,\nthen come back to this app.",
                         halign="center")
        return self.lbl

    def on_start(self):
        try:
            from android.permissions import request_permissions
            request_permissions(["android.permission.READ_EXTERNAL_STORAGE",
                                 "android.permission.WRITE_EXTERNAL_STORAGE"])
        except Exception:
            pass
        if not has_all_files():
            ask_all_files()
        self.started = False
        Clock.schedule_interval(self.wait_perm, 1)

    def wait_perm(self, dt):
        if self.started or not has_all_files():
            return
        self.started = True
        self.lbl.text = "Starting engine..."
        threading.Thread(target=self.boot, daemon=True).start()

    def boot(self):
        import guardian as g
        g.CFG["host"] = "127.0.0.1"
        g.JOBFN["apps"] = android_apps
        threading.Thread(target=g.serve, daemon=True).start()
        for _ in range(60):
            try:
                socket.create_connection(("127.0.0.1", g.CFG["port"]), timeout=1).close()
                break
            except OSError:
                time.sleep(0.5)
        show_webview(f"http://127.0.0.1:{g.CFG['port']}/?t={g.CFG['token']}")


if __name__ == "__main__":
    GuardianApp().run()
