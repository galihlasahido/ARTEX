// seciron-verdict.js — neutralize SecIron (com.coralline.sea) by sanitizing its
// verdict at every delivery point, instead of fighting the isolated app-zygote
// engine (workflow step 9, layer 2). SecIron computes the verdict in a separate
// SysCoreService process, then delivers it as a plain POJO (Sepolicy$Result)
// with public boolean fields — often via a logcat fallback when the zygote bind
// times out. The POJO is the weak point: clear the risk fields, force any()
// (the aggregate "something was detected") to false, at buildResult /
// readFromLogcat / parseJsonResult / parseSimpleResult / getResult / deliver.
//
//   frida -U -n <app> -l seciron-verdict.js
//   (pair with env-mask.js; SecIron's SELinux caller-context checks are the
//    hardest input to fool, which is exactly why intercepting the verdict wins.)
'use strict';

var TAG = '[sec] ';
function log(s) { console.log(TAG + s); }

Java.perform(function () {
  var PKG = 'com.coralline.sea.checkers.envdetect.';
  var Result, Sepolicy;
  try { Result = Java.use(PKG + 'Sepolicy$Result'); Sepolicy = Java.use(PKG + 'Sepolicy'); }
  catch (e) { log('SecIron classes not loaded yet (retry after onCreate): ' + e); return; }

  function setB(o, f, v) { try { o[f].value = v; } catch (e) {} }
  function clean(r, why) {
    if (!r) return r;
    try {
      ['magisk', 'kernelSU', 'lsposed', 'xposed', 'zygiskNext', 'aospSu', 'adbRoot',
       'permissiveStatus', 'denyUnknown', 'systemServerExecmem', 'policyLoadAnomaly']
        .forEach(function (f) { setB(r, f, false); });
      setB(r, 'selinuxEnabled', true); setB(r, 'selinuxEnforced', true);
      setB(r, 'appZygoteContext', true); setB(r, 'pidContextMatch', true);
      setB(r, 'procSelfContextMatch', true);
      setB(r, 'errorMsg', null); setB(r, 'summary', 'clean');
      setB(r, 'statusPolicyload', 0); setB(r, 'statusSequence', 0);
      log('sanitised (' + why + ')');
    } catch (e) {}
    return r;
  }

  try { Result.any.implementation = function () { return false; }; log('any() -> false'); } catch (e) {}

  function hookResultProducer(name) {
    try {
      Sepolicy[name].overloads.forEach(function (ov) {
        ov.implementation = function () { return clean(ov.apply(this, arguments), name); };
      });
      log('hooked ' + name);
    } catch (e) {}
  }
  ['buildResult', 'readFromLogcat', 'parseJsonResult', 'parseSimpleResult', 'getResult'].forEach(hookResultProducer);

  // deliver(Result, String) is the single funnel before any callback runs.
  try {
    Sepolicy.deliver.overloads.forEach(function (ov) {
      ov.implementation = function (r, src) { return ov.call(this, clean(r, 'deliver'), src); };
    });
    log('hooked deliver');
  } catch (e) {}

  // Event enforcement: force responseType -> 0 (informational) so a risk event
  // is logged but never triggers the dialog + exitApp.
  try {
    var EventData = Java.use('com.coralline.sea.EventData'); // adjust if the class differs
    EventData.getResponseType.implementation = function () { return 0; };
    log('EventData.getResponseType -> 0');
  } catch (e) { /* class name varies by build; find it via class enumeration */ }

  log('ready');
});
