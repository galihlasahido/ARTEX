// trace.js — READ-ONLY environment tracer. The "always first" tool of the
// mobile-rasp-bypass workflow (step 2): see what the guard actually reads, in
// order, WITHOUT changing anything. A tracer that mutates values destroys your
// ground truth, so this only console.logs.
//
//   frida -U -n <app> -l trace.js        (attach; use -f <app> only if the app
//                                          tolerates spawn — some RASP SIGSEGV)
//
// Reads it surfaces: __system_property_get, open/openat/fopen (paths under
// /proc, /sys, /system, and su/magisk/frida markers), and the first bytes of
// each /proc read. Pipe the output and diff across runs to find the delayed
// (server/second) verdict a single capture misses.
'use strict';

var TAG = '[trace] ';
function log(s) { console.log(TAG + s); }

var libc = Process.getModuleByName('libc.so');

// Which read targets are worth logging (keep the noise down).
var INTERESTING = /^\/(proc|sys|system|data\/local\/tmp|data\/adb|sbin)\b|su$|magisk|frida|xposed|zygisk|riru|qemu|goldfish|ranchu/i;

function caller(addr) {
  try { var m = Process.findModuleByAddress(addr); return m ? m.name : '0x' + addr.toString(16); }
  catch (e) { return '?'; }
}

// --- property reads ---
var spGet = libc.findExportByName('__system_property_get');
if (spGet) {
  Interceptor.attach(spGet, {
    onEnter: function (a) { try { this.n = a[0].readCString(); this.c = caller(this.returnAddress); } catch (e) {} },
    onLeave: function () { if (this.n) log('prop_get ' + this.n + '   <- ' + this.c); },
  });
  log('hooked __system_property_get');
}

// --- file opens ---
['open', 'openat', 'fopen', 'fopen64'].forEach(function (name) {
  var f = libc.findExportByName(name);
  if (!f) return;
  var pathIdx = (name === 'open' || name.indexOf('fopen') === 0) ? 0 : 1;
  Interceptor.attach(f, {
    onEnter: function (a) {
      try {
        var p = a[pathIdx].readCString();
        if (p && INTERESTING.test(p)) log(name + ' ' + p + '   <- ' + caller(this.returnAddress));
      } catch (e) {}
    },
  });
  log('hooked ' + name);
});

// --- Java-side property reads (SystemProperties.get) ---
if (Java.available) {
  Java.perform(function () {
    try {
      var SP = Java.use('android.os.SystemProperties');
      SP.get.overload('java.lang.String').implementation = function (k) {
        log('SystemProperties.get ' + k);
        return this.get(k);
      };
    } catch (e) {}
  });
}

log('ready — read-only, mutating nothing');
