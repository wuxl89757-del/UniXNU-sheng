# sheng USB-C host recovery for V2.8

Board base 358df514adf25918951b6391954964776d215315 and QcomDwc3 7c13943a757cd5e0234b51e13b159c858de6b57b. The workflow applies the source patch to its pinned checkout, verifies all four patched files, and builds the 16K macOS kernel with the existing independent storage policy. Firmware, charge authentication, voltage, and current limits are unchanged.

For host tests copy QcomUcsi.h, QcomDwc3.cpp and tests/ucsi_host.cpp from the unmodified driver into upstream/ and their updated versions into patched/. Run python test.py upstream <zig> then python test.py patched <zig>. The test extracts the actual role worker and uses mock IOKit callbacks. It checks delayed busy indications, missing reads, role selection, bounded controller retries and detach during backoff. Host tests do not qualify physical peripherals. No forced USB role is configured.

核对 USB-C 连接变化、限次重试及休眠后的状态同步。只读诊断使用 sysctl -n kern.unixnu_usb28。模拟不包含真实供电、USB 总线传输或用户输入，需用设备验证。
