// Keep the test boundary visible to recursive production-source guards.
use super::*;

#[cfg(test)]
mod cases {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    /// A fake parked child: finishes when the test says so, counts its polls.
    struct FakeChild {
        finished: Rc<Cell<bool>>,
        polls: Rc<Cell<usize>>,
    }

    impl ParkedChild for FakeChild {
        fn poll_finished(&mut self) -> bool {
            self.polls.set(self.polls.get() + 1);
            self.finished.get()
        }
        fn reap(self) {}
    }

    impl<P: ParkedChild> ChildSlotTable<P> {
        fn held_by(&self, origin: NftOrigin) -> usize {
            self.in_flight.iter().filter(|(_, o)| *o == origin).count()
                + self.parked.iter().filter(|(o, _)| *o == origin).count()
        }
    }

    fn fake(polls: &Rc<Cell<usize>>) -> (FakeChild, Rc<Cell<bool>>) {
        let finished = Rc::new(Cell::new(false));
        (
            FakeChild {
                finished: Rc::clone(&finished),
                polls: Rc::clone(polls),
            },
            finished,
        )
    }

    fn check_bounds(table: &ChildSlotTable<FakeChild>) {
        assert!(
            table.held() <= NFT_CHILD_SLOTS_TOTAL,
            "held {} over the cap",
            table.held()
        );
        assert!(
            table.held_by(NftOrigin::General) <= NFT_CHILD_SLOTS_GENERAL,
            "General took the reserved slot"
        );
        assert!(
            table.last_sweep_polls() <= NFT_CHILD_SLOTS_TOTAL,
            "unbounded sweep work"
        );
    }

    /// T10 (AGENTS rules 8 and 12): 10 x NFT_CHILD_SLOTS_TOTAL wedge episodes in
    /// waves of admit, time-out, park, late completion, sweep and re-admit, driven
    /// by explicit schedules with no processes and no sleeps.
    #[test]
    fn t10_slots_hold_their_cap_and_reserve_under_timeout_then_release_waves() {
        let polls = Rc::new(Cell::new(0));
        let mut table: ChildSlotTable<FakeChild> = ChildSlotTable::new();
        let mut episodes = 0;
        let mut pending: Vec<Rc<Cell<bool>>> = Vec::new();
        while episodes < 10 * NFT_CHILD_SLOTS_TOTAL {
            // A call that completes normally frees its slot at once.
            let done = table
                .admit(NftOrigin::General)
                .expect("an empty table admits");
            table.release(done);
            assert_eq!(table.held(), 0, "a completed call holds nothing");
            // Admit: general until refused, never past its pool.
            let mut general = Vec::new();
            loop {
                match table.admit(NftOrigin::General) {
                    Ok(id) => general.push(id),
                    Err(NftablesError::ChildSlotsExhausted {
                        origin: NftOrigin::General,
                    }) => break,
                    Err(other) => panic!("unexpected {other:?}"),
                }
                check_bounds(&table);
            }
            assert!(
                table.held() >= NFT_CHILD_SLOTS_GENERAL,
                "general refused only when full"
            );
            // While general is exhausted and the reserved slot is free, the net
            // install still gets in.
            let net = if table.held() < NFT_CHILD_SLOTS_TOTAL {
                Some(
                    table
                        .admit(NftOrigin::SafetyNet)
                        .expect("the reserved slot admits a net"),
                )
            } else {
                None
            };
            check_bounds(&table);
            assert!(table.admit(NftOrigin::General).is_err());
            // Time out and park every in-flight call: the slots stay held.
            for id in general.into_iter().chain(net) {
                let (child, finished) = fake(&polls);
                assert!(table.park(id, child).is_ok());
                pending.push(finished);
                episodes += 1;
                check_bounds(&table);
            }
            assert_eq!(
                table.held(),
                NFT_CHILD_SLOTS_TOTAL,
                "parking never frees a slot"
            );
            assert!(table.admit(NftOrigin::General).is_err());
            assert!(table.admit(NftOrigin::SafetyNet).is_err());
            check_bounds(&table);
            // Late completion of half the wave; the next admission sweeps it.
            let half = pending.len() / 2;
            for finished in pending.drain(..half) {
                finished.set(true);
            }
            table.sweep();
            check_bounds(&table);
            assert_eq!(
                table.parked(),
                pending.len(),
                "the sweep frees exactly the finished"
            );
            // The rest complete before the next wave.
            for finished in pending.drain(..) {
                finished.set(true);
            }
        }
        table.sweep();
        assert_eq!(table.held(), 0, "every finished child was reclaimed");
    }

    /// T10: the stated bound, not a stronger one. Four held General calls plus
    /// one parked SafetyNet child that never finishes refuse the next net
    /// install, and General never takes the reserved slot.
    #[test]
    fn t10_a_parked_safety_net_child_refuses_the_next_net_install() {
        let polls = Rc::new(Cell::new(0));
        let mut table: ChildSlotTable<FakeChild> = ChildSlotTable::new();
        for _ in 0..NFT_CHILD_SLOTS_GENERAL {
            table.admit(NftOrigin::General).expect("general admitted");
            check_bounds(&table);
        }
        assert!(matches!(
            table.admit(NftOrigin::General),
            Err(NftablesError::ChildSlotsExhausted {
                origin: NftOrigin::General
            })
        ));
        // General is exhausted and the reserved slot is free: the net gets in.
        let net = table
            .admit(NftOrigin::SafetyNet)
            .expect("the reserved slot admits");
        let (child, _never_finishes) = fake(&polls);
        assert!(table.park(net, child).is_ok());
        check_bounds(&table);
        // Four General held plus one parked SafetyNet child that never finishes:
        // the next net install is refused, as stated, and General stays refused.
        assert!(matches!(
            table.admit(NftOrigin::SafetyNet),
            Err(NftablesError::ChildSlotsExhausted {
                origin: NftOrigin::SafetyNet
            })
        ));
        assert!(table.admit(NftOrigin::General).is_err());
        assert_eq!(table.held_by(NftOrigin::General), NFT_CHILD_SLOTS_GENERAL);
        check_bounds(&table);
    }

    /// T12 (LINUX-NFT-PID-REUSE-KILL-01): the nft site inventory. Every field is
    /// parsed at the call site (kind from the callee token, origin from the
    /// `NftOrigin::` first argument, mutating from the verb) and compared to
    /// `NFT_INVOCATION_SITES` by multiset equality over the full tuple; there are
    /// exactly two spawn paths and the bounded wait is reached only through them.
    #[test]
    fn t12_the_nft_invocation_inventory_matches_every_call_site() {
        use crate::source_scan::{
            enclosing_fn, fn_body, offsets_of, production_part, without_comment_lines,
        };
        let code = without_comment_lines(&production_part(include_str!("../nftables.rs")));
        let mut found: Vec<String> = Vec::new();
        for (token, kind) in [
            ("run_nft(", NftSiteKind::Argv),
            ("run_nft_stdin(", NftSiteKind::Stdin),
        ] {
            for at in offsets_of(&code, token) {
                let before = &code[..at];
                if before.ends_with("fn ")
                    || before
                        .chars()
                        .last()
                        .is_some_and(|c| c.is_alphanumeric() || c == '_')
                {
                    continue;
                }
                let args = code[at + token.len()..].trim_start();
                let origin = if args.starts_with("NftOrigin::General") {
                    NftOrigin::General
                } else if args.starts_with("NftOrigin::SafetyNet") {
                    NftOrigin::SafetyNet
                } else {
                    panic!("a call site at {at} does not name its NftOrigin first");
                };
                let mutating = match kind {
                    NftSiteKind::Stdin => true,
                    NftSiteKind::Argv => {
                        let open = args.find('"').expect("an argv site names its verb");
                        let verb = &args[open + 1..];
                        let verb = &verb[..verb.find('"').expect("closed literal")];
                        match verb {
                            "delete" => true,
                            "-j" | "-a" | "list" => false,
                            other => panic!(
                                "unclassified nft argv verb {other:?}: classify it by hand \
                                 in NFT_INVOCATION_SITES"
                            ),
                        }
                    }
                };
                found.push(format!(
                    "{:?}",
                    (enclosing_fn(&code, at), kind, mutating, origin)
                ));
            }
        }
        let mut expected: Vec<String> = NFT_INVOCATION_SITES
            .iter()
            .map(|(f, kind, mutating, origin)| {
                format!("{:?}", (f.to_string(), *kind, *mutating, *origin))
            })
            .collect();
        found.sort();
        expected.sort();
        assert_eq!(found, expected);

        let spawns: Vec<String> = offsets_of(&code, "Command::new(")
            .into_iter()
            .map(|at| enclosing_fn(&code, at))
            .collect();
        assert_eq!(
            spawns,
            vec!["run_nft".to_string(), "run_nft_stdin".to_string()]
        );
        let callers_of = |callee: &str| -> Vec<String> {
            offsets_of(&code, callee)
                .into_iter()
                .filter(|at| !code[..*at].ends_with("fn "))
                .map(|at| enclosing_fn(&code, at))
                .collect()
        };
        // The bounded wait is reached only from the two runners: `run_nft`
        // through `wait_nft_bounded`, `run_nft_stdin` through the stdin feeder,
        // whose write-failure path also ends in the bounded wait (kill-and-park).
        assert_eq!(callers_of("wait_nft_bounded("), vec!["run_nft".to_string()]);
        assert_eq!(
            callers_of("feed_stdin_and_wait_with("),
            vec!["run_nft_stdin".to_string()]
        );
        assert_eq!(
            callers_of("wait_nft_bounded_with("),
            vec![
                "wait_nft_bounded".to_string(),
                "feed_stdin_and_wait_with".to_string(),
                "feed_stdin_and_wait_with".to_string(),
            ]
        );
        for runner in ["run_nft", "run_nft_stdin"] {
            assert!(fn_body(&code, runner).contains("admit_slot(&NFT_CHILD_SLOTS, origin)?"));
        }
    }

    /// T11 (structural half): production code never signals a bare pid.
    #[test]
    fn t11_no_raw_pid_kill_in_nftables_production_code() {
        let code = crate::source_scan::without_comment_lines(&crate::source_scan::production_part(
            include_str!("../nftables.rs"),
        ));
        assert!(
            !code.contains("libc::kill("),
            "an nft child is signalled only through its pidfd"
        );
    }

    /// T13: the syscall numbers this crate relies on for the two architectures
    /// it ships for, and the one derived worst-case figure.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn t13_pidfd_syscall_numbers_and_the_worst_case_are_pinned() {
        assert_eq!(libc::SYS_pidfd_open, 434);
        assert_eq!(libc::SYS_pidfd_send_signal, 424);
        assert_eq!(
            linux::NFT_CALL_WORST_CASE,
            linux::NFT_COMMAND_TIMEOUT + linux::NFT_KILL_GRACE + linux::NFT_REAP_GRACE
        );
    }

    /// TD2n (LINUX-SUPERVISOR-WEDGE-R1-01): the one nft call's worst case is
    /// 2700 ms, the figure the systemd watchdog interval is derived from. Must
    /// match `WATCHDOG_HOOK_NFT_WAIT` in `src/daemon.rs`, which pins the same
    /// literal on its side (TD2), so an nft budget edited here turns this red
    /// and names the daemon mirror that must move with it.
    #[cfg(target_os = "linux")]
    #[test]
    fn td2n_nft_call_worst_case_matches_the_watchdog_hook_nft_wait() {
        assert_eq!(
            linux::NFT_CALL_WORST_CASE,
            std::time::Duration::from_millis(2700)
        );
        assert_eq!(
            linux::NFT_CALL_WORST_CASE,
            crate::daemon::WATCHDOG_HOOK_NFT_WAIT
        );
    }

    #[cfg(target_os = "linux")]
    mod linux_children {
        use super::super::linux::{
            admit_slot, feed_stdin_and_wait_with, pidfd_kill, pidfd_open, wait_nft_bounded_with,
            NftSlotTable, NftWaitBudget,
        };
        use super::super::{ChildSlotTable, ChildStuckStage, NftOrigin, NftablesError};
        use std::process::{Command, Stdio};
        use std::sync::Mutex;
        use std::time::{Duration, Instant};

        /// A slot table owned by one test, so no test shares the process table.
        fn local_table() -> &'static Mutex<NftSlotTable> {
            Box::leak(Box::new(Mutex::new(ChildSlotTable::new())))
        }

        fn held(table: &'static Mutex<NftSlotTable>) -> usize {
            table.lock().unwrap_or_else(|e| e.into_inner()).held()
        }

        fn piped(command: &mut Command) -> std::process::Child {
            command
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn test child")
        }

        /// These tests spawn real children and T11 (d) counts the process's open
        /// pidfds, so they run one at a time: a concurrent sibling's pidfd would
        /// otherwise read as a leak (flake risk named by the round-1 code gate).
        static SERIAL: Mutex<()> = Mutex::new(());

        fn serial() -> std::sync::MutexGuard<'static, ()> {
            SERIAL.lock().unwrap_or_else(|e| e.into_inner())
        }

        /// A command budget far below `sleep 5`, so T11 (a) always reaches the
        /// kill. 20 ms is short on purpose; it is only ever used against a child
        /// that is meant to overrun it.
        const WEDGE_COMMAND_BUDGET: Duration = Duration::from_millis(20);

        const SHORT: NftWaitBudget = NftWaitBudget {
            command: WEDGE_COMMAND_BUDGET,
            kill_grace: Duration::from_millis(200),
            reap_grace: Duration::from_millis(500),
        };

        /// For children that are meant to COMPLETE (`true`): a command budget with
        /// slack for a loaded CI runner, so a slow fork is never read as a wedge.
        /// 5 s = 250 x the wedge budget; `true` finishes in well under 100 ms.
        const COMPLETES: NftWaitBudget = NftWaitBudget {
            command: Duration::from_secs(5),
            ..SHORT
        };

        /// T11 (a): a child past its budget is killed through its pidfd and the
        /// call returns within the budget, freeing its slot.
        #[test]
        fn t11_a_a_wedged_child_is_killed_through_its_pidfd_within_the_budget() {
            let _serial = serial();
            let table = local_table();
            let ticket = admit_slot(table, NftOrigin::General).expect("admit");
            let child = piped(Command::new("sleep").arg("5"));
            let started = Instant::now();
            let result = wait_nft_bounded_with(child, ticket, SHORT);
            let took = started.elapsed();
            assert!(
                matches!(&result, Err(NftablesError::InvocationFailed(m)) if m.contains("exceeded")),
                "{result:?}"
            );
            assert!(
                took < SHORT.command + SHORT.kill_grace + SHORT.reap_grace,
                "took {took:?}"
            );
            assert_eq!(held(table), 0, "a reaped child frees its slot");
        }

        /// T11 (b): a child whose descendant holds its stdout cannot be reaped, so
        /// it stays parked in its slot until the descendant dies and a sweep joins it.
        #[test]
        fn t11_b_an_unreapable_child_stays_parked_until_a_sweep_joins_it() {
            let _serial = serial();
            let table = local_table();
            let dir = tempfile::TempDir::new().expect("tempdir");
            let pid_file = dir.path().join("descendant.pid");
            let script = format!("sleep 30 & echo $! > {}; exec sleep 30", pid_file.display());
            let ticket = admit_slot(table, NftOrigin::General).expect("admit");
            let child = piped(Command::new("sh").args(["-c", &script]));
            let result = wait_nft_bounded_with(child, ticket, SHORT);
            assert!(
                matches!(
                    result,
                    Err(NftablesError::ChildStuck {
                        stage: ChildStuckStage::NotReaped
                    })
                ),
                "{result:?}"
            );
            assert_eq!(held(table), 1, "the stuck child keeps its slot");
            let pid: libc::pid_t = std::fs::read_to_string(&pid_file)
                .expect("descendant pid")
                .trim()
                .parse()
                .expect("numeric pid");
            // SAFETY: the pid names this test's own live grandchild (it is still
            // holding the pipe, so it has not exited and cannot have been reused).
            unsafe { libc::kill(pid, libc::SIGKILL) };
            let deadline = Instant::now() + Duration::from_secs(10);
            while held(table) != 0 {
                assert!(
                    Instant::now() < deadline,
                    "the sweep never reclaimed the slot"
                );
                table.lock().unwrap_or_else(|e| e.into_inner()).sweep();
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        /// T11 (c): once the child is reaped its pidfd refuses the signal with
        /// ESRCH; it can never reach a process that reused the pid.
        #[test]
        fn t11_c_a_pidfd_after_reap_answers_esrch() {
            let _serial = serial();
            let mut child = Command::new("true").spawn().expect("spawn");
            let fd = pidfd_open(child.id()).expect("pidfd_open on a 5.3+ kernel");
            child.wait().expect("reap");
            assert_eq!(pidfd_kill(&fd), Err(libc::ESRCH));
        }

        fn open_pidfds() -> usize {
            std::fs::read_dir("/proc/self/fd")
                .expect("procfs")
                .filter_map(|e| e.ok())
                .filter_map(|e| std::fs::read_link(e.path()).ok())
                .filter(|target| target.to_string_lossy().contains("pidfd"))
                .count()
        }

        /// T11 (d): the pidfd is closed on every non-parked path, so 100 completed
        /// calls leave the process's open pidfd count unchanged. Uses the
        /// `COMPLETES` budget: with the 20 ms wedge budget a slow fork of `true`
        /// on a loaded runner was killed and read as a failure (flake risk).
        #[test]
        fn t11_d_completed_calls_leak_no_pidfd() {
            let _serial = serial();
            let table = local_table();
            let before = open_pidfds();
            for _ in 0..100 {
                let ticket = admit_slot(table, NftOrigin::General).expect("admit");
                let child = piped(&mut Command::new("true"));
                wait_nft_bounded_with(child, ticket, COMPLETES).expect("true completes");
            }
            assert_eq!(open_pidfds(), before, "a completed call leaked its pidfd");
            assert_eq!(held(table), 0);
        }

        /// R1 (LINUX-NFT-PID-REUSE-KILL-01): a stdin write that fails (the child
        /// closed its stdin and kept running) never returns past a live child. The
        /// child is killed through its pidfd and joined, or parked with its slot
        /// held; a free slot with a live child is the escape this pins.
        #[test]
        fn r1_a_failed_stdin_write_kills_and_joins_or_parks_the_child() {
            let _serial = serial();
            let table = local_table();
            let dir = tempfile::TempDir::new().expect("tempdir");
            let pid_file = dir.path().join("child.pid");
            // `exec sleep` keeps the shell's pid, so `$$` names the live child.
            let program = format!("echo $$ > {}; exec 0<&-; exec sleep 30", pid_file.display());
            let ticket = admit_slot(table, NftOrigin::General).expect("admit");
            let child = Command::new("sh")
                .args(["-c", &program])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn test child");
            // 1 MiB: larger than any pipe buffer, so the write is still blocked
            // when the child closes its read end and fails with EPIPE.
            let script = "x".repeat(1 << 20);
            let result = feed_stdin_and_wait_with(child, ticket, &script, COMPLETES);
            assert!(
                matches!(&result, Err(NftablesError::InvocationFailed(m)) if m.contains("stdin")),
                "{result:?}"
            );
            let pid: libc::pid_t = std::fs::read_to_string(&pid_file)
                .expect("child pid")
                .trim()
                .parse()
                .expect("numeric pid");
            // SAFETY: signal 0 only probes; the pid is this test's own child.
            let alive = unsafe { libc::kill(pid, 0) } == 0;
            let slots = held(table);
            if alive && slots == 0 {
                // SAFETY: as above; reap the escaped child so the run leaves nothing.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
            assert!(
                slots == 1 || !alive,
                "a failed stdin write freed its slot ({slots} held) with the child still alive"
            );
        }
    }
}
