// dialog-neutralize.js — the "don't fight, hide" dialog defeat (workflow step 9).
// Six ways of BLOCKING a RASP reject dialog all fail: returning false from the
// show method is the SDK's "failed to show -> exit" path; faking a true return
// leaves the SDK's internal state inconsistent and SIGSEGVs native; swallowing
// the verdict trips a watchdog. What works: let Dialog.show() run FULLY (window
// created, layout measured, dialog lifecycle complete) so the SDK sees a normal
// "shown", then make the window invisible and click-through AFTER. Plus a no-op
// on the explicit exit path.
//
// CONFIG: PKG filters which dialogs to hide (the RASP's own, from the stack the
// dialog-trace.js capture showed). Hiding every dialog breaks legitimate app UI.
//   frida -U -n <app> -l dialog-neutralize.js
'use strict';

// ---- CONFIG: only hide dialogs whose class is from the protection SDK --------
var PKG = /appsec\.everisk|coralline\.sea|AppGuard|RiskDialog|rasp|antifraud/i;
// Also no-op these explicit exit helpers if present (name varies by SDK):
var EXIT_HELPERS = [
  ['com.appsec.everisk.core.UiUtil', 'exitApp'],
  // add the exitApp/forceExit helper the class dump revealed, e.g.:
  // ['com.coralline.sea.UiUtil', 'exitApp'],
];
// -----------------------------------------------------------------------------

var TAG = '[neut] ';
function log(s) { console.log(TAG + s); }

Java.perform(function () {
  var Dialog = Java.use('android.app.Dialog');
  var View = Java.use('android.view.View');
  var LP = Java.use('android.view.WindowManager$LayoutParams');

  Dialog.show.overload().implementation = function () {
    var r = this.show(); // run every side effect first
    try {
      var name = this.getClass().getName();
      if (PKG.test(name)) {
        var win = this.getWindow();
        if (win) {
          var attrs = win.getAttributes();
          attrs.alpha.value = 0.0; win.setAttributes(attrs);
          win.setDimAmount(0.0);
          try { win.clearFlags(LP.FLAG_DIM_BEHIND.value); } catch (e) {}
          var flags = LP.FLAG_NOT_TOUCHABLE.value | LP.FLAG_NOT_FOCUSABLE.value;
          win.setFlags(flags, flags);           // taps pass through to the app
          win.getDecorView().setVisibility(View.INVISIBLE.value);
          log('hid dialog ' + name);
        }
      }
    } catch (e) { log('hide err ' + e); }
    return r;
  };
  log('Dialog.show wrapped (show-then-hide for ' + PKG + ')');

  EXIT_HELPERS.forEach(function (pair) {
    try {
      var C = Java.use(pair[0]);
      C[pair[1]].overloads.forEach(function (ov) {
        ov.implementation = function () { log('blocked ' + pair[0] + '.' + pair[1]); };
      });
      log('no-op ' + pair[0] + '.' + pair[1]);
    } catch (e) {}
  });

  log('ready — reach the screen, then verify a COLD start (>=45s)');
});
