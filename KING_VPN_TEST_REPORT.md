# KING VPN — Test Report (Session 014)

## Executed tests

| Test target | Result | Detail |
|---|---|---|
| `test_xray_core_adapter_java.py` | PASS | 1 Python unittest; compiles and executes the five JVM adapter/lifecycle/concurrency/deadline/cancellation/launch-failure harnesses. |
| `test_xray_service_wiring_contract.py` | PASS | 3 tests. |
| `test_xray_deadline_contract.py` | PASS | 7 tests. |

All three commands exited 0.

Commands:
```bash
python3 -m unittest discover -s test -p 'test_xray_core_adapter_java.py'
python3 -m unittest discover -s test -p 'test_xray_service_wiring_contract.py'
python3 -m unittest discover -s test -p 'test_xray_deadline_contract.py'
```

## Full suite
The full command `python3 -m unittest discover -s test -p 'test_*.py'` was attempted. The execution environment automatically interrupted the Python operation at its 60-second limit. No full-suite pass/fail count is claimed for Session 014.

## Not run / not verified
- Flutter/Dart tests and analyzer.
- Android Gradle build and native Xray AAR.
- Android device install/runtime.
- Real TUN traffic, DNS/IP leak, throughput, failover, or operator-network tests.

Session 013 reported Flutter/Dart, Android SDK/NDK, Gradle, gomobile and ADB unavailable. Their availability was not independently rechecked in Session 014.
