// dialog-trace.js — find WHO shows the rejection dialog (workflow step 6).
// A dialog/toast is layer 3 (the effect); the decision is upstream. One Java
// stack trace from Dialog.show usually maps the whole chain to concrete
// class/method names (e.g. UiUtil.showDialogV2 <- RiskStubAPI$BroadcastReceiver),
// which turns "guess the property" into "read a specific API contract".
//
//   frida -U -n <app> -l dialog-trace.js
//
// Hooks the common "something appeared on screen" surfaces and prints the Java
// (and native) stack without suppressing anything — still read-only.
'use strict';

var TAG = '[dlg] ';
function log(s) { console.log(TAG + s); }

Java.perform(function () {
  var Throwable = Java.use('java.lang.Throwable');
  function jstack(n) {
    try { return Throwable.$new().getStackTrace().slice(0, n || 14).join('\n'); }
    catch (e) { return '(no java stack)'; }
  }

  function hook(cls, method, label, overloadFilter) {
    try {
      var C = Java.use(cls);
      var m = C[method];
      (m.overloads || [m]).forEach(function (ov) {
        ov.implementation = function () {
          log('=== ' + label + ' : ' + this.getClass().getName());
          try { log(jstack()); } catch (e) {}
          return ov.apply(this, arguments);
        };
      });
      log('hooked ' + cls + '.' + method);
    } catch (e) { log('skip ' + cls + '.' + method + ' (' + e + ')'); }
  }

  hook('android.app.Dialog', 'show', 'Dialog.show');
  hook('android.app.AlertDialog$Builder', 'show', 'AlertDialog.Builder.show');
  hook('android.widget.Toast', 'makeText', 'Toast.makeText');
  // setText fires for most on-screen messages; noisy but decisive on a reject.
  try {
    var TV = Java.use('android.widget.TextView');
    TV.setText.overload('java.lang.CharSequence').implementation = function (cs) {
      var s = cs ? cs.toString() : '';
      if (/root|emulat|tamper|secur|not.?eligible|tidak|modifi|risk|jailbreak/i.test(s)) {
        log('=== TextView.setText : "' + s.slice(0, 80) + '"');
        log(jstack(10));
      }
      return this.setText(cs);
    };
    log('hooked TextView.setText (filtered)');
  } catch (e) {}

  log('ready — reproduce the rejection and read the first stack');
});
