beelink-gate: frontend_observation=/home/drew/.local/state/beelink-gate/requests/request-opuocf4t/frontend.json
beelink-gate: frontend_observation=/home/drew/.local/state/beelink-gate/requests/request-opuocf4t/frontend.json
beelink-gate: normal FIFO place reserved on both beelinks
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: auto chose beelink1 after 0s (beelink1: host=beelink1 state=free cache=warm slots=1 load=44.48 limit=55.0 host_cpu=44.48 next=- recovered=0 admission=host-psi capacity={"mode":"host_psi","metric":"some_avg10","observed_at":1792992891.37798,"some_avg10":44.48,"limit":55.0,"held":false,"reason":"host_psi"} reason=; beelink2: host=beelink2 state=busy cache=warm slots=0 load=93.85 limit=55.0 host_cpu=93.68 next=- recovered=0 admission=host-psi capacity={"mode":"host_psi","metric":"some_avg10","observed_at":1792992918.6998138,"some_avg10":93.85,"limit":55.0,"held":true,"reason":"host_psi"} reason=host PSI some avg10 admission held)
beelink-gate: probe diagnostic host=beelink1 attempt=0 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: gate_id=beelink1-85d6f6169ac1f74c8cc895f82a9ac45c; reconnect with beelink-gate --attach beelink1-85d6f6169ac1f74c8cc895f82a9ac45c
Running as unit: beelink-gate-beelink1-85d6f6169ac1f74c8cc895f82a9ac45c.service; invocation ID: 1d1f991b8ba94d2db36561f20d9c096c
beelink-gate: submitted gate_id=beelink1-85d6f6169ac1f74c8cc895f82a9ac45c
beelink-gate: disk_floor_gib in /home/drew/.config/beelink-gate/limits is retired and ignored; admission is free - live reservations - request >= the lifecycle minimum
beelink-gate: UNSUPPORTED kernel io.weight; systemd IOWeight configured, device enforcement unproved
beelink-gate: release priority unknown: worker_changed_or_prior_lookup_unknown; using host PSI admission
beelink-gate: admission {"mode":"host_psi","metric":"some_avg10","observed_at":1792992928.366914,"some_avg10":45.22,"limit":55.0,"held":false,"reason":"host_psi"}
beelink-gate: disk_floor_gib in /home/drew/.config/beelink-gate/limits is retired and ignored; admission is free - live reservations - request >= the lifecycle minimum
beelink-gate: UNSUPPORTED kernel io.weight; systemd IOWeight configured, device enforcement unproved
beelink-gate: admission {"mode":"host_psi","metric":"some_avg10","observed_at":1792992929.5810235,"some_avg10":47.35,"limit":55.0,"held":false,"reason":"host_psi"}
beelink-gate: using second checkout magnetar-rust@1
beelink-gate: waiting for a host gate slot (6 running)
beelink-gate: release priority unknown: worker_changed_or_prior_lookup_unknown; using host PSI admission
beelink-gate: not admitted on beelink1 within 60s (no free host slot); placing the gate again
beelink-gate: placement 1 on beelink1 gave the host back after waiting; probing both again
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: auto chose beelink1 after 0s (beelink1: host=beelink1 state=free cache=warm slots=0 load=43.22 limit=55.0 host_cpu=43.22 next=- recovered=0 admission=host-psi capacity={"mode":"host_psi","metric":"some_avg10","observed_at":1792992990.1669006,"some_avg10":43.22,"limit":55.0,"held":false,"reason":"host_psi"} reason=; beelink2: host=beelink2 state=busy cache=warm slots=0 load=90.61 limit=55.0 host_cpu=91.43 next=- recovered=0 admission=host-psi capacity={"mode":"host_psi","metric":"some_avg10","observed_at":1792993018.3815846,"some_avg10":90.61,"limit":55.0,"held":true,"reason":"host_psi"} reason=host PSI some avg10 admission held)
beelink-gate: probe diagnostic host=beelink1 attempt=0 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: gate_id=beelink1-1778064da14f34d5b9a232d276b77094; reconnect with beelink-gate --attach beelink1-1778064da14f34d5b9a232d276b77094
Running as unit: beelink-gate-beelink1-1778064da14f34d5b9a232d276b77094.service; invocation ID: e88c0bdb320046d1988075f1c7970b5b
beelink-gate: submitted gate_id=beelink1-1778064da14f34d5b9a232d276b77094
beelink-gate: disk_floor_gib in /home/drew/.config/beelink-gate/limits is retired and ignored; admission is free - live reservations - request >= the lifecycle minimum
beelink-gate: UNSUPPORTED kernel io.weight; systemd IOWeight configured, device enforcement unproved
beelink-gate: release priority unknown: worker_changed_or_prior_lookup_unknown; using host PSI admission
beelink-gate: waiting 0s of 1800s: host CPU PSI some avg10 holds admission: {"mode":"host_psi","metric":"some_avg10","observed_at":1792993028.775229,"some_avg10":63.37,"limit":55.0,"held":true,"reason":"host_psi"}
beelink-gate: release priority unknown: worker_changed_or_prior_lookup_unknown; using host PSI admission
beelink-gate: release priority unknown: worker_changed_or_prior_lookup_unknown; using host PSI admission
beelink-gate: waiting 63s of 1800s: host CPU PSI some avg10 holds admission: {"mode":"host_psi","metric":"some_avg10","observed_at":1792993091.866711,"some_avg10":55.71,"limit":55.0,"held":true,"reason":"host_psi"}
beelink-gate: not admitted on beelink1 within 60s (host CPU PSI some avg10 holds admission: {"mode":"host_psi","metric":"some_avg10","observed_at":1792993091.866711,"some_avg10":55.71,"limit":55.0,"held":true,"reason":"host_psi"}); placing the gate again
beelink-gate: placement 2 on beelink1 gave the host back after waiting; probing both again
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: no beelink is both free for this repo and under its load limit after 0s; waiting (beelink1: host=beelink1 state=busy cache=warm slots=2 load=58.32 limit=55.0 host_cpu=58.32 next=- recovered=0 admission=host-psi capacity={"mode":"host_psi","metric":"some_avg10","observed_at":1792993095.1748846,"some_avg10":58.32,"limit":55.0,"held":true,"reason":"host_psi"} reason=host PSI some avg10 admission held; beelink2: host=beelink2 state=busy cache=warm slots=0 load=85.06 limit=55.0 host_cpu=87.26 next=- recovered=0 admission=host-psi capacity={"mode":"host_psi","metric":"some_avg10","observed_at":1792993139.487724,"some_avg10":85.06,"limit":55.0,"held":true,"reason":"host_psi"} reason=host PSI some avg10 admission held)
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: no beelink is both free for this repo and under its load limit after 75s; waiting (beelink1: host=beelink1 state=busy cache=warm slots=2 load=56.89 limit=55.0 host_cpu=56.89 next=- recovered=0 admission=host-psi capacity={"mode":"host_psi","metric":"some_avg10","observed_at":1792993175.240026,"some_avg10":56.89,"limit":55.0,"held":true,"reason":"host_psi"} reason=host PSI some avg10 admission held; beelink2: host=beelink2 state=busy cache=warm slots=0 load=88.28 limit=55.0 host_cpu=87.14 next=- recovered=0 admission=host-psi capacity={"mode":"host_psi","metric":"some_avg10","observed_at":1792993190.94448,"some_avg10":88.28,"limit":55.0,"held":true,"reason":"host_psi"} reason=host PSI some avg10 admission held)
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: no beelink is both free for this repo and under its load limit after 182s; waiting (beelink1: host=beelink1 state=busy cache=warm slots=4 load=59.38 limit=55.0 host_cpu=59.38 next=- recovered=0 admission=host-psi capacity={"mode":"host_psi","metric":"some_avg10","observed_at":1792993276.7435377,"some_avg10":59.38,"limit":55.0,"held":true,"reason":"host_psi"} reason=host PSI some avg10 admission held; beelink2: host=beelink2 state=refused cache=cold slots=0 load=- limit=- host_cpu=- next=2026-10-26T05:46:45Z recovered=0 admission=release-held capacity=null reason=release priority held: release_critical_host_hold)
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: auto chose beelink1 after 275s (beelink1: host=beelink1 state=free cache=warm slots=1 load=32.33 limit=55.0 host_cpu=32.33 next=- recovered=0 admission=host-psi capacity={"mode":"host_psi","metric":"some_avg10","observed_at":1792993370.0075207,"some_avg10":32.33,"limit":55.0,"held":false,"reason":"host_psi"} reason=; beelink2: host=beelink2 state=refused cache=cold slots=0 load=- limit=- host_cpu=- next=2026-10-26T05:48:20Z recovered=0 admission=release-held capacity=null reason=release priority held: release_critical_host_hold)
beelink-gate: probe diagnostic host=beelink1 attempt=0 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: gate_id=beelink1-845c194db971ce3ab0bf510656332d8f; reconnect with beelink-gate --attach beelink1-845c194db971ce3ab0bf510656332d8f
Running as unit: beelink-gate-beelink1-845c194db971ce3ab0bf510656332d8f.service; invocation ID: 66f44dbd8bd945d48070ab9c2087aa9a
beelink-gate: submitted gate_id=beelink1-845c194db971ce3ab0bf510656332d8f
beelink-gate: disk_floor_gib in /home/drew/.config/beelink-gate/limits is retired and ignored; admission is free - live reservations - request >= the lifecycle minimum
beelink-gate: UNSUPPORTED kernel io.weight; systemd IOWeight configured, device enforcement unproved
beelink-gate: release priority unknown: worker_changed_or_prior_lookup_unknown; using host PSI admission
beelink-gate: waiting 1s of 1800s: host CPU PSI some avg10 holds admission: {"mode":"host_psi","metric":"some_avg10","observed_at":1792993407.5802038,"some_avg10":62.65,"limit":55.0,"held":true,"reason":"host_psi"}
beelink-gate: release priority unknown: worker_changed_or_prior_lookup_unknown; using host PSI admission
beelink-gate: admission {"mode":"host_psi","metric":"some_avg10","observed_at":1792993438.6393905,"some_avg10":53.12,"limit":55.0,"held":false,"reason":"host_psi"}
beelink-gate: disk_floor_gib in /home/drew/.config/beelink-gate/limits is retired and ignored; admission is free - live reservations - request >= the lifecycle minimum
beelink-gate: UNSUPPORTED kernel io.weight; systemd IOWeight configured, device enforcement unproved
beelink-gate: admission {"mode":"host_psi","metric":"some_avg10","observed_at":1792993439.2151175,"some_avg10":53.12,"limit":55.0,"held":false,"reason":"host_psi"}
beelink-gate: using second checkout magnetar-rust@1
beelink-gate: waiting for a host gate slot (6 running)
beelink-gate: UNSUPPORTED kernel io.weight; systemd IOWeight configured, device enforcement unproved
beelink-gate: waiting 61s of 1800s: host CPU PSI some avg10 holds admission: {"mode":"host_psi","metric":"some_avg10","observed_at":1792993467.1412811,"some_avg10":60.58,"limit":55.0,"held":true,"reason":"host_psi"}
beelink-gate: not admitted on beelink1 within 60s (host CPU PSI some avg10 holds admission: {"mode":"host_psi","metric":"some_avg10","observed_at":1792993467.1412811,"some_avg10":60.58,"limit":55.0,"held":true,"reason":"host_psi"}); placing the gate again
beelink-gate: placement 3 on beelink1 gave the host back after waiting; probing both again
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: no beelink is both free for this repo and under its load limit after 0s; waiting (beelink1: host=beelink1 state=busy cache=warm slots=0 load=62.87 limit=55.0 host_cpu=62.87 next=- recovered=0 admission=host-psi capacity={"mode":"host_psi","metric":"some_avg10","observed_at":1792993470.4227736,"some_avg10":62.87,"limit":55.0,"held":true,"reason":"host_psi"} reason=host PSI some avg10 admission held; beelink2: host=beelink2 state=refused cache=cold slots=0 load=- limit=- host_cpu=- next=2026-10-26T05:49:46Z recovered=0 admission=release-held capacity=null reason=release priority held: release_critical_host_hold)
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: no beelink is both free for this repo and under its load limit after 80s; waiting (beelink1: host=beelink1 state=busy cache=warm slots=1 load=59.66 limit=55.0 host_cpu=59.66 next=- recovered=0 admission=host-psi capacity={"mode":"host_psi","metric":"some_avg10","observed_at":1792993550.6552634,"some_avg10":59.66,"limit":55.0,"held":true,"reason":"host_psi"} reason=host PSI some avg10 admission held; beelink2: host=beelink2 state=refused cache=cold slots=0 load=- limit=- host_cpu=- next=2026-10-26T05:50:57Z recovered=0 admission=release-held capacity=null reason=release priority held: release_critical_host_hold)
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink1 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: probe diagnostic host=beelink2 attempt=1 phase=remote_probe result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: auto chose beelink1 after 141s (beelink1: host=beelink1 state=free cache=warm slots=0 load=45.73 limit=55.0 host_cpu=45.73 next=- recovered=0 admission=host-psi capacity={"mode":"host_psi","metric":"some_avg10","observed_at":1792993612.5325189,"some_avg10":45.73,"limit":55.0,"held":false,"reason":"host_psi"} reason=; beelink2: host=beelink2 state=refused cache=cold slots=0 load=- limit=- host_cpu=- next=2026-10-26T05:51:56Z recovered=0 admission=release-held capacity=null reason=release priority held: release_critical_host_hold)
beelink-gate: probe diagnostic host=beelink1 attempt=0 phase=windows_policy_ssh result=command_zero exit=0 nested_phase=none nested_exit=unknown stderr=discarded cause=unknown
beelink-gate: waited 729s across placements; staying on beelink1 in its place in line
beelink-gate: gate_id=beelink1-a40f3841dde742a9cf47d0b59b434c86; reconnect with beelink-gate --attach beelink1-a40f3841dde742a9cf47d0b59b434c86
Running as unit: beelink-gate-beelink1-a40f3841dde742a9cf47d0b59b434c86.service; invocation ID: 13a0e39f87184f8f8567bec4648a8a82
beelink-gate: submitted gate_id=beelink1-a40f3841dde742a9cf47d0b59b434c86
beelink-gate: disk_floor_gib in /home/drew/.config/beelink-gate/limits is retired and ignored; admission is free - live reservations - request >= the lifecycle minimum
beelink-gate: UNSUPPORTED kernel io.weight; systemd IOWeight configured, device enforcement unproved
beelink-gate: release priority unknown: worker_changed_or_prior_lookup_unknown; using host PSI admission
beelink-gate: waiting 1s of 1800s: host CPU PSI some avg10 holds admission: {"mode":"host_psi","metric":"some_avg10","observed_at":1792993629.0989633,"some_avg10":63.73,"limit":55.0,"held":true,"reason":"host_psi"}
beelink-gate: admission {"mode":"host_psi","metric":"some_avg10","observed_at":1792993644.8344357,"some_avg10":54.93,"limit":55.0,"held":false,"reason":"host_psi"}
beelink-gate: disk_floor_gib in /home/drew/.config/beelink-gate/limits is retired and ignored; admission is free - live reservations - request >= the lifecycle minimum
beelink-gate: UNSUPPORTED kernel io.weight; systemd IOWeight configured, device enforcement unproved
beelink-gate: admission {"mode":"host_psi","metric":"some_avg10","observed_at":1792993645.6927085,"some_avg10":54.93,"limit":55.0,"held":false,"reason":"host_psi"}
beelink-gate: using second checkout magnetar-rust@1
beelink-gate: waiting for a host gate slot (6 running)
beelink-gate: STARVED: running past the 6-slot cap on beelink1 after 747s; SHIP_MAX_WORKERS is halved
beelink-gate: UNSUPPORTED kernel io.weight; systemd IOWeight configured, device enforcement unproved
beelink-gate: admission {"mode":"host_psi","metric":"some_avg10","observed_at":1792993646.8557074,"some_avg10":51.5,"limit":55.0,"held":false,"reason":"host_psi"}
beelink-gate: lock, host slot and admission {"mode":"host_psi","metric":"some_avg10","observed_at":1792993646.8557074,"some_avg10":51.5,"limit":55.0,"held":false,"reason":"host_psi"} admitted on beelink1 after 730s gate_id=beelink1-a40f3841dde742a9cf47d0b59b434c86
beelink-gate: disk_floor_gib in /home/drew/.config/beelink-gate/limits is retired and ignored; admission is free - live reservations - request >= the lifecycle minimum
beelink-gate: UNSUPPORTED kernel io.weight; systemd IOWeight configured, device enforcement unproved
beelink-gate: admission {"mode":"host_psi","metric":"some_avg10","observed_at":1792993648.1634371,"some_avg10":50.5,"limit":55.0,"held":false,"reason":"host_psi"}
environment: line 4: sparse_normalize: command not found
beelink-gate: sparse patterns applied to idle cache /home/drew/.cache/beelink-gate/github.com/tangle-discovery/magnetar-rust@1
environment: line 4: sparse_normalize: command not found
beelink-gate: sparse patterns applied to idle cache /home/drew/.cache/beelink-gate/github.com/tangle-network/hospitality-agent
environment: line 4: sparse_normalize: command not found
beelink-gate: sparse patterns applied to idle cache /home/drew/.cache/beelink-gate/github.com/tangle-network/creative-agent@1
environment: line 4: sparse_normalize: command not found
beelink-gate: sparse patterns applied to idle cache /home/drew/.cache/beelink-gate/github.com/tangle-network/hardware-agent
environment: line 4: sparse_normalize: command not found
beelink-gate: sparse patterns applied to idle cache /home/drew/.cache/beelink-gate/github.com/tangle-network/tangle-tools@light
environment: line 4: sparse_normalize: command not found
beelink-gate: sparse patterns applied to idle cache /home/drew/.cache/beelink-gate/github.com/tangle-network/agent-app@1
environment: line 4: sparse_normalize: command not found
beelink-gate: sparse patterns applied to idle cache /home/drew/.cache/beelink-gate/github.com/tangle-network/agent-container
environment: line 4: sparse_normalize: command not found
beelink-gate: sparse patterns applied to idle cache /home/drew/.cache/beelink-gate/github.com/tangle-network/creative-agent
environment: line 4: sparse_normalize: command not found
beelink-gate: sparse patterns applied to idle cache /home/drew/.cache/beelink-gate/github.com/drewstone/agent-record@1
environment: line 4: sparse_normalize: command not found
beelink-gate: sparse patterns applied to idle cache /home/drew/.cache/beelink-gate/github.com/drewstone/tangle-devops
beelink-gate: cache prune: cache_before=None cache_after=37289140224 free_before=187514105856 free_after=187452473344
beelink-gate: fetching ea3e6a6b7119520413bf17d8a81cf08b726a1727 and 2 tracking branch(es) into /home/drew/.cache/beelink-gate/github.com/tangle-discovery/magnetar-rust@1
beelink-gate: UNSUPPORTED kernel io.weight; systemd IOWeight configured, device enforcement unproved
beelink-gate: admission {"mode":"host_psi","metric":"some_avg10","observed_at":1792993655.1744473,"some_avg10":48.77,"limit":55.0,"held":false,"reason":"host_psi"}
From github.com:tangle-discovery/magnetar-rust
 * branch            ea3e6a6b7119520413bf17d8a81cf08b726a1727 -> FETCH_HEAD
 * [new branch]      runs/magnetar-rust-20261025b/supervised-manager-f4035919a9f9 -> origin/runs/magnetar-rust-20261025b/supervised-manager-f4035919a9f9
/home/drew/.local/state/beelink-gate/jobs/beelink1-a40f3841dde742a9cf47d0b59b434c86/gate.sh: line 4752: sparse_normalize: command not found
/home/drew/.local/state/beelink-gate/jobs/beelink1-a40f3841dde742a9cf47d0b59b434c86/gate.sh: line 4777: sparse_normalize: command not found
Warning: you are leaving 2 commits behind, not connected to
any of your branches:

  de5882e DIET-A fix: slots map drops the code; ExtraTab destructure (compile fixes from beelink1 gate)
  20853c9 DIET-A+B (scale-2-22-green): staged G assembly + chunked-coset encode/open

If you want to keep them by creating a new branch, this may be a good time
to do so with:

 git branch <new-branch-name> de5882e

HEAD is now at ea3e6a6 verify-growth-closure: ladder resolves binaries via CARGO_TARGET_DIR like bench.sh (gate turbo cache redirects cargo output)
beelink-gate: disk_floor_gib in /home/drew/.config/beelink-gate/limits is retired and ignored; admission is free - live reservations - request >= the lifecycle minimum
beelink-gate: skipping dependency install for this check
CARGO_TARGET_DIR=/home/drew/.cache/beelink-gate/github.com/tangle-discovery/magnetar-rust@1/.git/beelink-gate-target BIN=/home/drew/.cache/beelink-gate/github.com/tangle-discovery/magnetar-rust@1/.git/beelink-gate-target/release
=== identity ===
ea3e6a6b7119520413bf17d8a81cf08b726a1727
ea3e6a6 verify-growth-closure: ladder resolves binaries via CARGO_TARGET_DIR like bench.sh (gate turbo cache redirects cargo output)
beelink-gate: disk_floor_gib in /home/drew/.config/beelink-gate/limits is retired and ignored; admission is free - live reservations - request >= the lifecycle minimum
beelink-gate: placement handoff gate_id=beelink1-a40f3841dde742a9cf47d0b59b434c86
beelink-gate: running bash scripts/verify-ladder.sh
Linux 6.18.54.1-microsoft-standard-WSL2 x86_64
16
seed sha256: 66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925
=== build ===
warning: `mprove` (bin "witness-check") generated 1 warning (run `cargo fix --bin "witness-check" -p mprove` to apply 1 suggestion)
    Finished `release` profile [optimized] target(s) in 2m 16s
=== shape fib_m12 : guests/fibonacci.elf --cycles 4096 ===
preprocess_ms=363 vk_bytes=155
vk sha256: e75e9eab211e88a0fe2cae59f7a27d7c0dea50919d2638c2324d1a6a929fc392
ELAPSED_MS 5975
MAX_RSS_KIB 57488
prove_wall_ms_incl_rtime=6359
proof_bytes=477532
proof sha256: 1cc0ad146ccc6af9bc1e09cd3e6a3b4007131112e011fb1c411e4778b6f1e6c8
header: log2_T=7 retired=108 (T=2^7, flag was 4096)
verify_ms[1]=193
verify_ms[2]=120
verify_ms[3]=160
verify[profile] ACCEPT
--- phase ladder (fib_m12) ---
[c3-timing]          v_parse     start 
[c3-timing]      v_verify_vs     0.031 s
[c3-timing]     v_twist_regs     0.102 s
[c3-timing]      v_twist_ram     0.000 s
[c3-timing]           v_tape     0.001 s
[c3-timing]           v_scan     0.000 s
[c3-timing]          v_state     0.000 s
[c3-timing]          v_shift     0.001 s
[c3-timing]          v_store     0.000 s
[c3-timing]          v_shout     0.000 s
[c3-timing]       v_assemble     0.000 s
[c3-timing]     v_pcs_decode     0.000 s
[mpcs-timing]              vpcs:layout     start
[mpcs-timing]         vpcs:claims_prep     0.000 s
[mpcs-timing]              vpcs:params     0.000 s
[mpcs-timing]       vpcs:claim_absorbs     0.000 s
[mpcs-timing]        vpcs:mosaic_batch     0.076 s
[mpcs-timing]          rs:setup+alphas     0.000 s
[mpcs-timing]                rs:rounds     0.000 s
[mpcs-timing]             rs:transpose     0.000 s
[mpcs-timing]          vpcs:ringswitch     0.150 s
[mpcs-timing]       lig0:queries s=149     0.490 s
[mpcs-timing]       lig0:absorb+merkle     0.000 s
[mpcs-timing]     lig0:enforced+eqfold     0.077 s
[mpcs-timing]          lig:finalrounds     0.000 s
[mpcs-timing]         lag8:polys s=128     0.095 s
[mpcs-timing]       lag8:ffts clen=256     0.275 s
[mpcs-timing]          lag8:invert+psi     0.546 s
[mpcs-timing]                lag8:fold     0.000 s
[mpcs-timing]          lig:lag_sum k=8     0.000 s
[mpcs-timing]            vpcs:ligerito     0.000 s
[c3-timing]            v_pcs     1.711 s
[mpcs-timing]          rs:setup+alphas     0.000 s
[mpcs-timing]                rs:rounds     0.000 s
[mpcs-timing]             rs:transpose     0.000 s
[mpcs-timing]        lig0:queries s=16     0.000 s
[mpcs-timing]       lig0:absorb+merkle     0.000 s
[mpcs-timing]     lig0:enforced+eqfold     0.000 s
[mpcs-timing]          lig:finalrounds     0.000 s
[mpcs-timing]          lag1:polys s=14     0.000 s
[mpcs-timing]        lag1:ffts clen=16     0.000 s
[mpcs-timing]          lag1:invert+psi     0.000 s
[mpcs-timing]                lag1:fold     0.000 s
[mpcs-timing]          lig:lag_sum k=1     0.000 s
[c3-timing]       v_rom_open     0.001 s
[mpcs-timing]          rs:setup+alphas     0.000 s
[mpcs-timing]                rs:rounds     0.000 s
[mpcs-timing]             rs:transpose     0.000 s
[mpcs-timing]         lig0:queries s=8     0.000 s
[mpcs-timing]       lig0:absorb+merkle     0.000 s
[mpcs-timing]     lig0:enforced+eqfold     0.000 s
[mpcs-timing]          lig:finalrounds     0.000 s
[mpcs-timing]           lag0:polys s=7     0.000 s
[mpcs-timing]         lag0:ffts clen=8     0.000 s
[mpcs-timing]          lag0:invert+psi     0.000 s
[mpcs-timing]                lag0:fold     0.000 s
[mpcs-timing]          lig:lag_sum k=0     0.000 s
[c3-timing]      v_ram0_open     0.000 s
--- end ladder (fib_m12) ---
=== shape fibsc_e12 : guests/scale/bin/fibonacci-scale.e12.elf --cycles 4096 ===
preprocess_ms=910 vk_bytes=155
vk sha256: 01905d4f305a18ad96148d3cd22d1159a59a984843b4e253348b940685b3bd19
ELAPSED_MS 33015
MAX_RSS_KIB 492632
prove_wall_ms_incl_rtime=33269
proof_bytes=661912
proof sha256: 44fa44a7edde4aed68a90658a0e697a8aea1426f91e7298892824ffd66f035fa
header: log2_T=12 retired=3141 (T=2^12, flag was 4096)
verify_ms[1]=438
verify_ms[2]=145
verify_ms[3]=153
verify[profile] ACCEPT
--- phase ladder (fibsc_e12) ---
[c3-timing]          v_parse     start 
[c3-timing]      v_verify_vs     0.251 s
[c3-timing]     v_twist_regs     0.000 s
[c3-timing]      v_twist_ram     0.122 s
[c3-timing]           v_tape     0.035 s
[c3-timing]           v_scan     0.000 s
[c3-timing]          v_state     0.000 s
[c3-timing]          v_shift     0.001 s
[c3-timing]          v_store     0.000 s
[c3-timing]          v_shout     0.000 s
[c3-timing]       v_assemble     0.000 s
[c3-timing]     v_pcs_decode     0.000 s
[mpcs-timing]              vpcs:layout     start
[mpcs-timing]         vpcs:claims_prep     0.000 s
[mpcs-timing]              vpcs:params     0.000 s
[mpcs-timing]       vpcs:claim_absorbs     0.001 s
[mpcs-timing]        vpcs:mosaic_batch     0.001 s
[mpcs-timing]          rs:setup+alphas     0.000 s
[mpcs-timing]                rs:rounds     0.001 s
[mpcs-timing]             rs:transpose     0.000 s
[mpcs-timing]          vpcs:ringswitch     0.174 s
[mpcs-timing]       lig0:queries s=149     0.000 s
[mpcs-timing]       lig0:absorb+merkle     0.017 s
[mpcs-timing]     lig0:enforced+eqfold     0.151 s
[mpcs-timing] lig1:rounds+queries s=149     0.000 s
[mpcs-timing]       lig1:absorb+merkle     0.000 s
[mpcs-timing]     lig1:enforced+eqfold     0.000 s
[mpcs-timing]          lig:finalrounds     0.000 s
[mpcs-timing]        lag13:polys s=131     0.008 s
[mpcs-timing]      lag13:ffts clen=256     0.009 s
[mpcs-timing]         lag13:invert+psi     0.001 s
[mpcs-timing]               lag13:fold     0.000 s
[mpcs-timing]         lig:lag_sum k=13     0.000 s
[mpcs-timing]        lag10:polys s=135     0.001 s
[mpcs-timing]      lag10:ffts clen=256     0.002 s
[mpcs-timing]         lag10:invert+psi     0.000 s
[mpcs-timing]               lag10:fold     0.000 s
[mpcs-timing]         lig:lag_sum k=10     0.000 s
[mpcs-timing]            vpcs:ligerito     0.000 s
[c3-timing]            v_pcs     0.365 s
[mpcs-timing]          rs:setup+alphas     0.000 s
[mpcs-timing]                rs:rounds     0.000 s
[mpcs-timing]             rs:transpose     0.000 s
[mpcs-timing]        lig0:queries s=16     0.000 s
[mpcs-timing]       lig0:absorb+merkle     0.000 s
[mpcs-timing]     lig0:enforced+eqfold     0.000 s
[mpcs-timing]          lig:finalrounds     0.000 s
[mpcs-timing]          lag1:polys s=14     0.000 s
[mpcs-timing]        lag1:ffts clen=16     0.000 s
[mpcs-timing]          lag1:invert+psi     0.000 s
[mpcs-timing]                lag1:fold     0.000 s
[mpcs-timing]          lig:lag_sum k=1     0.000 s
[c3-timing]       v_rom_open     0.000 s
[mpcs-timing]          rs:setup+alphas     0.000 s
[mpcs-timing]                rs:rounds     0.000 s
[mpcs-timing]             rs:transpose     0.000 s
[mpcs-timing]         lig0:queries s=8     0.000 s
[mpcs-timing]       lig0:absorb+merkle     0.000 s
[mpcs-timing]     lig0:enforced+eqfold     0.000 s
[mpcs-timing]          lig:finalrounds     0.000 s
[mpcs-timing]           lag0:polys s=7     0.000 s
[mpcs-timing]         lag0:ffts clen=8     0.000 s
[mpcs-timing]          lag0:invert+psi     0.000 s
[mpcs-timing]                lag0:fold     0.000 s
[mpcs-timing]          lig:lag_sum k=0     0.000 s
[c3-timing]      v_ram0_open     0.000 s
--- end ladder (fibsc_e12) ---
=== shape fib_m20 : guests/fibonacci.elf --cycles 1048576 ===
preprocess_ms=169 vk_bytes=155
vk sha256: e75e9eab211e88a0fe2cae59f7a27d7c0dea50919d2638c2324d1a6a929fc392
ELAPSED_MS 5041
MAX_RSS_KIB 166788
prove_wall_ms_incl_rtime=5319
proof_bytes=477532
proof sha256: 1cc0ad146ccc6af9bc1e09cd3e6a3b4007131112e011fb1c411e4778b6f1e6c8
header: log2_T=7 retired=108 (T=2^7, flag was 1048576)
verify_ms[1]=50
verify_ms[2]=194
verify_ms[3]=32
verify[profile] ACCEPT
--- phase ladder (fib_m20) ---
[c3-timing]          v_parse     start 
[c3-timing]      v_verify_vs     0.004 s
[c3-timing]     v_twist_regs     0.013 s
[c3-timing]      v_twist_ram     0.000 s
[c3-timing]           v_tape     0.000 s
[c3-timing]           v_scan     0.000 s
[c3-timing]          v_state     0.000 s
[c3-timing]          v_shift     0.001 s
[c3-timing]          v_store     0.000 s
[c3-timing]          v_shout     0.000 s
[c3-timing]       v_assemble     0.000 s
[c3-timing]     v_pcs_decode     0.000 s
[mpcs-timing]              vpcs:layout     start
[mpcs-timing]         vpcs:claims_prep     0.000 s
[mpcs-timing]              vpcs:params     0.000 s
[mpcs-timing]       vpcs:claim_absorbs     0.000 s
[mpcs-timing]        vpcs:mosaic_batch     0.000 s
[mpcs-timing]          rs:setup+alphas     0.000 s
[mpcs-timing]                rs:rounds     0.000 s
[mpcs-timing]             rs:transpose     0.000 s
[mpcs-timing]          vpcs:ringswitch     0.006 s
[mpcs-timing]       lig0:queries s=149     0.000 s
[mpcs-timing]       lig0:absorb+merkle     0.000 s
[mpcs-timing]     lig0:enforced+eqfold     0.004 s
[mpcs-timing]          lig:finalrounds     0.000 s
[mpcs-timing]         lag8:polys s=128     0.003 s
[mpcs-timing]       lag8:ffts clen=256     0.001 s
[mpcs-timing]          lag8:invert+psi     0.000 s
[mpcs-timing]                lag8:fold     0.000 s
[mpcs-timing]          lig:lag_sum k=8     0.000 s
[mpcs-timing]            vpcs:ligerito     0.000 s
[c3-timing]            v_pcs     0.017 s
[mpcs-timing]          rs:setup+alphas     0.000 s
[mpcs-timing]                rs:rounds     0.000 s
[mpcs-timing]             rs:transpose     0.000 s
[mpcs-timing]        lig0:queries s=16     0.000 s
[mpcs-timing]       lig0:absorb+merkle     0.000 s
[mpcs-timing]     lig0:enforced+eqfold     0.000 s
[mpcs-timing]          lig:finalrounds     0.000 s
[mpcs-timing]          lag1:polys s=14     0.000 s
[mpcs-timing]        lag1:ffts clen=16     0.000 s
[mpcs-timing]          lag1:invert+psi     0.000 s
[mpcs-timing]                lag1:fold     0.000 s
[mpcs-timing]          lig:lag_sum k=1     0.000 s
[c3-timing]       v_rom_open     0.000 s
[mpcs-timing]          rs:setup+alphas     0.000 s
[mpcs-timing]                rs:rounds     0.000 s
[mpcs-timing]             rs:transpose     0.000 s
[mpcs-timing]         lig0:queries s=8     0.000 s
[mpcs-timing]       lig0:absorb+merkle     0.000 s
[mpcs-timing]     lig0:enforced+eqfold     0.000 s
[mpcs-timing]          lig:finalrounds     0.000 s
[mpcs-timing]           lag0:polys s=7     0.000 s
[mpcs-timing]         lag0:ffts clen=8     0.000 s
[mpcs-timing]          lag0:invert+psi     0.000 s
[mpcs-timing]                lag0:fold     0.000 s
[mpcs-timing]          lig:lag_sum k=0     0.000 s
[c3-timing]      v_ram0_open     0.000 s
--- end ladder (fib_m20) ---
=== shape fibsc_e20 : guests/scale/bin/fibonacci-scale.e20.elf --cycles 1048576 ===
(e20 in flight at capture time 2026-10-26T06:21:35Z)
