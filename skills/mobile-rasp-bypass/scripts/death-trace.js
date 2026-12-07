// death-trace.js — find WHO kills the process when it dies with no Java
// exception (workflow toolkit). Hooks every exit/abort/signal path (Frida-17
// API: Process.getModuleByName('libc.so').findExportByName, NOT the removed
// Module.findExportByName(null, ...)) plus the Java exit APIs.
//
// ALWAYS pair it with logcat — the real answer often comes from the tombstone,
// not from Frida (a native kill shows up there, not in these hooks):
//   adb logcat -d | grep -E "Fatal signal|DEBUG   :|has died|Abort message"
//
// Triage by what you see:
//   tombstone + "Fatal signal"      -> native crash: fix the input / avoid the path
//   "VM exiting with result code"   -> explicit exit(): hook it (below)
//   "has died: fg TOP" (neither)    -> killed by system: foreground/ANR/LMK
//   nothing at all                  -> _exit()/thread death: trace tgkill/syscall
//
//   frida -U -n <app> -l death-trace.js
'use strict';

var TAG = '[death] ';
function log(s) { console.log(TAG + s); }
var libc = Process.getModuleByName('libc.so');

function bt(ctx) {
  try { return Thread.backtrace(ctx, Backtracer.ACCURATE).map(DebugSymbol.fromAddress).join('\n'); }
  catch (e) { return '(no accurate backtrace — trust logcat tombstone instead)'; }
}

['exit', '_exit', 'exit_group', 'abort', 'kill', 'tgkill', 'pthread_kill', 'raise'].forEach(function (name) {
  var f = libc.findExportByName(name);
  if (!f) return;
  Interceptor.attach(f, {
    onEnter: function (a) {
      log('native ' + name + '(' + (name === 'exit' || name === '_exit' || name === 'raise' ? a[0] : a[0] + ',' + a[1]) + ')');
      log(bt(this.context));
    },
  });
  log('hooked ' + name);
});

if (Java.available) Java.perform(function () {
  [['java.lang.System', 'exit'], ['java.lang.Runtime', 'halt'],
   ['android.os.Process', 'killProcess'], ['android.os.Process', 'sendSignal']]
    .forEach(function (p) {
      try {
        var C = Java.use(p[0]);
        C[p[1]].overloads.forEach(function (ov) {
          ov.implementation = function () {
            log('JAVA ' + p[0] + '.' + p[1] + '(' + Array.prototype.join.call(arguments, ',') + ')');
            try { log(Java.use('java.lang.Throwable').$new().getStackTrace().slice(0, 12).join('\n')); } catch (e) {}
            return ov.apply(this, arguments);
          };
        });
        log('hooked ' + p[0] + '.' + p[1]);
      } catch (e) {}
    });
});

log('ready — reproduce the death, then also read the logcat tombstone');
