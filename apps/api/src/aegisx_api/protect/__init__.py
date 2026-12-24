"""AegisX Protect — the always-on endpoint guard built on the AegisX engine.

One unprivileged daemon (``aegisx protect``) that combines what the operator
tools do one at a time:

* **Download guard** — inotify watches the user's download/desktop/temp folders,
  statically scans every file the moment it is written, and quarantines a
  dangerous one (reversible: ``aegisx quarantine restore``).
* **Running-software scan** — every process is checked for dangerous behavior
  (its command line, through the same detection rules), suspicious traits of its
  executable (fileless memfd, running from /tmp or /dev/shm, deleted binary,
  kernel-thread masquerade) and a static scan of non-system executables/scripts.
* **Reversible freeze** — in ``freeze`` mode a critical process is stopped with
  SIGSTOP (never killed); the user is alerted and decides: release or end it.
* **Alerts** — desktop popups with action buttons plus a durable JSONL event log.
"""
