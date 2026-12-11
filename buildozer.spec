[app]
title = PhoneGuardian
package.name = phoneguardian
package.domain = org.guardian
source.dir = .
source.include_exts = py,png,jpg,kv,atlas,xml,txt
source.exclude_dirs = .github,bin,.buildozer
version = 1.0

requirements = python3,kivy,flask,flask-sock,simple-websocket,wsproto,h11,werkzeug,jinja2,click,itsdangerous,markupsafe,blinker,android,pyjnius

orientation = portrait
fullscreen = 0

android.permissions = INTERNET,READ_EXTERNAL_STORAGE,WRITE_EXTERNAL_STORAGE,MANAGE_EXTERNAL_STORAGE,QUERY_ALL_PACKAGES,WAKE_LOCK,FOREGROUND_SERVICE,POST_NOTIFICATIONS
android.api = 33
android.minapi = 24
android.archs = arm64-v8a
android.accept_sdk_license = True
android.extra_manifest_application_arguments = extra_app_args.xml

[buildozer]
log_level = 2
warn_on_root = 1
