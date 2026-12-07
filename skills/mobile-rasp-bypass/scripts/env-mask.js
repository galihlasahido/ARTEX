// env-mask.js — CALLER-LIMITED environment masking (workflow step 4).
// Masks device properties, android.os.Build, and /proc contents so a RASP SDK
// sees a stock device — but ONLY when the GUARD module is the caller. Global
// spoofing of ro.hardware.egl / ro.board.platform breaks the emulator's EGL
// loader ("couldn't find an OpenGL ES implementation"), and handing ART/Flutter
// a rewritten /proc/self/maps crashes them on stale address bookkeeping. So the
// golden rule of RASP bypass: "who else reads this value?" -> limit by caller.
//
// CONFIG: set GUARD_MOD to your target's guard native libs (find them with the
// read-only tracer: the module shown next to the /proc + prop reads), and PROPS
// to a stock-device profile. Then: frida -U -n <app> -l env-mask.js
'use strict';

// ---- CONFIG -----------------------------------------------------------------
// Guard native modules whose reads should be spoofed. Add the libs the tracer
// attributes the checks to (e.g. libdatajar.so for SecIron, libAppGuard.so /
// libRiskStub.so for AppSealing, libm7afc.so / lible5c.so for DexGuard native).
var GUARD_MOD = /libAppGuard|libdatajar|libRiskStub|coralline|m7afc|le5c|resourcesjamaica/i;

// A plausible stock device (Samsung S23). Keep ro.hardware.egl / ro.board.platform
// here but they are ONLY applied to guard callers (see EGL_SENSITIVE).
var PROPS = {
  'ro.kernel.qemu': '0', 'ro.boot.qemu': '0', 'ro.boot.qemu.avd_name': '',
  'ro.hardware': 'qcom', 'ro.boot.hardware': 'qcom', 'ro.hardware.egl': 'adreno',
  'ro.board.platform': 'kalama', 'ro.soc.manufacturer': 'QTI', 'ro.soc.model': 'SM8550',
  'ro.product.model': 'SM-S918B', 'ro.product.brand': 'samsung',
  'ro.product.manufacturer': 'samsung', 'ro.product.device': 'dm3q',
  'ro.product.name': 'dm3qxxx', 'ro.product.board': 'kalama',
  'ro.build.fingerprint': 'samsung/dm3qxxx/dm3q:16/BP2A.250605.031.A3/S918BXXU6EXF1:user/release-keys',
  'ro.build.tags': 'release-keys', 'ro.build.type': 'user', 'ro.debuggable': '0',
  'ro.secure': '1', 'ro.bootloader': 'S918BXXU6EXF1',
  'ro.product.cpu.abi': 'arm64-v8a', 'service.adb.root': '0',
};
var BUILD = { MODEL: 'SM-S918B', MANUFACTURER: 'samsung', BRAND: 'samsung',
  DEVICE: 'dm3q', PRODUCT: 'dm3qxxx', HARDWARE: 'qcom', BOARD: 'kalama',
  BOOTLOADER: 'S918BXXU6EXF1', TAGS: 'release-keys', TYPE: 'user',
  FINGERPRINT: PROPS['ro.build.fingerprint'] };
// -----------------------------------------------------------------------------

var TAG = '[mask] ';
function log(s) { console.log(TAG + s); }
var libc = Process.getModuleByName('libc.so');
var busy = false, keep = [];
var EGL_SENSITIVE = /^(ro\.hardware\.egl|ro\.board\.platform|persist\.graphics\.egl)$/;

function isGuard(addr) {
  try { var m = Process.findModuleByAddress(addr); return !!(m && GUARD_MOD.test(m.name)); }
  catch (e) { return false; }
}
function keepBuf(s) { var b = Memory.alloc(s.length + 1); b.writeUtf8String(s); keep.push(b); return b; }
function fakeProp(name, guard) {
  if (EGL_SENSITIVE.test(name) && !guard) return undefined; // never break the EGL loader
  return PROPS[name];
}

// __system_property_get(name, buf)
var spGet = libc.findExportByName('__system_property_get');
if (spGet) Interceptor.attach(spGet, {
  onEnter: function (a) { if (busy) return; this.g = isGuard(this.returnAddress);
    try { this.n = a[0].readCString(); this.b = a[1]; } catch (e) {} },
  onLeave: function (r) { if (busy || !this.n) return; var v = fakeProp(this.n, this.g);
    if (v !== undefined) { try { this.b.writeUtf8String(v); r.replace(ptr(v.length)); } catch (e) {} } },
});

// --- /proc content via fopen -> fmemopen (guard callers only) ---
function readReal(p) { busy = true; try { return File.readAllText(p); } catch (e) { return null; } finally { busy = false; } }
function filterLines(txt, bad) { return !txt ? txt : txt.split('\n').filter(function (l) { return l && !bad.test(l); }).join('\n') + '\n'; }
function fakeFor(p) {
  if (!p) return null;
  if (/\/maps$/.test(p)) return filterLines(readReal(p), /frida|gum-js|linjector|magisk|\/data\/adb|zygisk|riru/i);
  if (/mounts$|mountinfo$/.test(p)) return filterLines(readReal(p), /magisk|\/data\/adb|zygisk|riru|KSU|apatch|debug_ramdisk/i);
  if (/status$/.test(p)) { var t = readReal(p); return t ? t.replace(/TracerPid:\s*\d+/g, 'TracerPid:\t0') : t; }
  if (p === '/proc/cpuinfo') { var c = readReal(p); return c ? c.replace(/goldfish|ranchu/gi, 'sm8550') : c; }
  if (p === '/proc/version') { var v = readReal(p); return v ? v.replace(/goldfish|ranchu/gi, 'sm8550') : v; }
  if (p === '/proc/cmdline') return 'androidboot.hardware=qcom androidboot.verifiedbootstate=green androidboot.selinux=enforcing\n';
  return null;
}
var fmemopen = libc.findExportByName('fmemopen'), fclose = libc.findExportByName('fclose');
['fopen', 'fopen64'].forEach(function (name) {
  var f = libc.findExportByName(name); if (!f || !fmemopen) return;
  Interceptor.attach(f, {
    onEnter: function (a) { if (busy) return; this.g = isGuard(this.returnAddress);
      try { this.p = a[0].readCString(); } catch (e) {} },
    onLeave: function (r) {
      if (busy || !this.p || r.isNull() || !this.g) return; // guard callers only
      var fake = fakeFor(this.p); if (fake == null) return;
      try {
        var nb = keepBuf(fake);
        var st = new NativeFunction(fmemopen, 'pointer', ['pointer', 'size_t', 'pointer'])(nb, fake.length, Memory.allocUtf8String('r'));
        if (st.isNull()) return;
        try { new NativeFunction(fclose, 'int', ['pointer'])(r); } catch (e) {}
        r.replace(st); log('spoof ' + this.p);
      } catch (e) {}
    },
  });
});

// --- hide root/emulator/frida paths from open/access (all callers, benign) ---
var BAD = /qemu|goldfish|ranchu|genymotion|bluestacks|\/s?bin\/su$|\/system\/xbin\/su$|magisk|\/data\/adb|frida|zygisk|riru/i;
['open', 'openat', 'access', 'faccessat'].forEach(function (n) {
  var f = libc.findExportByName(n); if (!f) return;
  var idx = (n === 'open' || n === 'access') ? 0 : 1;
  Interceptor.attach(f, {
    onEnter: function (a) { try { var p = a[idx].readCString(); this.bad = !!p && BAD.test(p); } catch (e) {} },
    onLeave: function (r) { if (this.bad) r.replace(ptr(-1)); },
  });
});

// --- Java Build + SystemProperties ---
if (Java.available) Java.perform(function () {
  try { var B = Java.use('android.os.Build'); Object.keys(BUILD).forEach(function (k) { try { B[k].value = BUILD[k]; } catch (e) {} }); } catch (e) {}
  try {
    var SP = Java.use('android.os.SystemProperties');
    SP.native_get.overload('java.lang.String').implementation = function (k) { return PROPS[k] !== undefined ? PROPS[k] : this.native_get(k); };
  } catch (e) {}
});

log('ready — spoofing limited to GUARD_MOD callers');
