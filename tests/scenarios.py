"""Observable subcases of TESTS-v2. Values are synthetic, times in seconds.
Each vector starts in a fresh fixture. Only inputs are sent to a driver.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Case:
    id: str
    name: str
    given: dict
    expected: dict


CASES = []


def case(n, name, given, **expected):
    CASES.append(Case(f"T{n:03}", name, given, expected))


case(1, "import", dict(starts=2, clients=["A"], policy="r1", pending=["B"], events=["e"]),
     clients=["A"], policy="r1", pending=["B"], events=["e"], registrations=1)
case(2, "rollback", dict(source="truncated", restore="0.8.23"),
     exit=1, database=False, sourceChanged=False, diagnostic=True, restoredHealth="ok")
for method in ["readLogs", "writePolicy"]:
    case(3, method, dict(role="user", operation=method, revision="r1"),
         authorized=False, revision="r1", disclosedRows=0)
case(4, "isolation", dict(registered=["A", "B"], caller="A", revoke="A"),
     ownBefore=True, peer=False, ownAfterRestart=False, peerOwnAfter=True)
for reason in ["untrusted", "hostname", "expired"]:
    case(5, reason, dict(certificate=reason), sentBodyBytes=0, diagnostic="trust", fallbackHttp=False)
case(6, "system", dict(service="SYSTEM", owner="A", pc="pc1", observer="pc2", use="confirmed"),
     sessions=1, observerOwner="A", logOwner="A", machine="pc1", timeZone="UTC")
case(7, "replay", dict(events=["use:s1:e1", "use:s1:e1", "stop:s1:e2", "use:s2:e3", "stop:s1:e4"]),
     active=["s2"], starts=["s1", "s2"], distinctEventCount=4)
for reason in ["useFailed", "systemAmbiguous"]:
    case(8, reason, dict(result=reason), confirmedSessions=0, confirmedOwner=None)
case(9, "freshness", dict(elapsed=[0, 61, 121, 122], heartbeats=[0, 122], session="s1"),
     states=["confirmed", "unconfirmed", "expired", "confirmed"], starts=[0, 0, 0, 0], releases=0)
for shift in [-3600, 3600]:
    case(10, "clock"+str(shift), dict(limit=1200, restartAt=300, clockShift=shift),
         timers=1, remaining=900)
case(11, "priority", dict(default=30, overrides={"PC1/A": 10}, connect=["PC1/A", "PC1/B", "PC2/A"], revision="v3"),
     minutes=[10, 30, 30], sources=["profile", "global", "global"], revisions=["v3"]*3)
case(12, "inherit", dict(profile=10, actions=["inherit", "global:25", "connect"], actor="admin"),
     minutes=25, source="global", auditActor="admin", auditBefore=10, auditAfter=None)
for channel in ["api", "ui"]:
    for name, value, valid in [("min", 1, True), ("max", 480, True), ("zero", 0, False),
                               ("over", 481, False), ("decimal", 1.5, False), ("text", "abc", False),
                               ("empty", "", False)]:
        case(13, channel+"-"+name, dict(channel=channel, current=20, minutes=value),
             accepted=valid, minutes=value if valid else 20, revisionsAdded=int(valid))
case(14, "offline", dict(online=False, minutes=15, actions=["reconnect", "ack", "restart"]),
     statuses=["pending", "applied"], minutesAfterRestart=15)
case(15, "conflict", dict(initial=20, sameRevisionWrites=[10, 30]),
     results=["applied", "conflict"], minutes=10, revisionsAdded=1)
case(16, "next", dict(startLimit=20, globalChangeAt=300, newMinutes=5),
     currentDeadline=1200, nextMinutes=5, promptMinutes=5)
case(17, "retry", dict(remaining=180, extend=300, commands=["c1", "c1"]),
     remaining=480, executions=1, auditCount=1)
case(17, "cap", dict(remaining=28800, extend=60, commands=["c1"]),
     remaining=28800)
case(18, "yes", dict(original=1200, remaining=480, setRemaining=120, answer="yes"),
     prompts=[120], nextDeadline=1320, stops=0)
for answer, at in [("no", 60), ("timeout", 120)]:
    case(19, answer, dict(limit=60, answer=answer, client=True, agent=True),
         prompts=1, stopTimes=[at], confirmed=True, recordedStops=1)
for name, sid, age in [("previous", "s0", 10), ("expired", "s1", 61)]:
    case(20, name, dict(current="s1", target=sid, age=age, deadline=900, extend=300),
         accepted=False, deadline=900)
case(21, "closed", dict(client=False, agent=True, limit=60, stop="failed"),
     prompts=1, successEvents=0, errorVisible=True, active=True)
case(22, "queue", dict(vpn=True, offline=["server", "dfs"], use=30, stop=90, restart=100, reconnect=120),
     queueAfterRestart=2, sessions=[[30, 90]], pendingAfterAck=0)
case(23, "staleCache", dict(cache="old", shared="old", device="free", addressError=True, syncs=2),
     activeAfterEach=[[], []], newUse=True)
case(24, "newOwner", dict(local=["old"], cache=["old"], physical="peer", shared="peer"),
     local=[], shared="peer", physical="peer", stops=0)
for origin in ["active", "cache"]:
    case(25, origin, dict(origin=origin, confirmed="s1", start=123, rename=["old", "new"]),
         addresses=["new"], ids=["s1"], starts=[123], timers=1)
for issue in ["offline", "ambiguous"]:
    case(26, issue, dict(first=issue, second="known"), pending=["first"], synced=["second"], stops=0)
case(27, "bridge", dict(simultaneous=["legacy:e1", "agent:e2"], imports=2),
     events=["e1", "e2"], repeatedWrites=0, pending=0)
case(28, "target", dict(active=["s1", "s2"], target="s1", reason="test", response="free"),
     stopped=["s1"], active=["s2"], verified=True, auditReason="test")
case(29, "changed", dict(target="s1", ownerBeforeStop="s2"),
     stopCalls=0, active=["s2"], result="refused")
case(30, "filter", dict(filters=["day", "name", "pc", "token", "vpn", "reason"], matching=["e2"],
                        oldOpen="e1", ad=False), ids=["e2"], display="login", oldActive=False)
case(31, "export", dict(pages=[["=1+1", "ivan"], ["anna"]], secretMarker="secret-sentinel"),
     cells=["=1+1", "ivan", "anna"], formulaCells=0, leakedMarkers=0, zoneShown=True)
case(32, "dashboard", dict(devices=["X:busy", "X:busy", "Y:unknown", "Z:free"]),
     totals=[1, 1, 1], busy=["X"], unknown=["Y"], free=["Z"])
hubs = [f"10.14.0.{n}:6565" for n in range(70,75)]
case(33, "addresses", dict(initial=hubs[:4], add=["10.14.0.74", hubs[4], "256.1.2.3", "192.0.2.1:65536"]),
     addresses=hubs, rejected=[2, 3])
case(34, "cancel", dict(ip="192.0.2.1", newIp="192.0.2.2", confirm=False, cancelDelete=True),
     ip="192.0.2.1", bindings=["A"], deletes=0)
case(35, "delivery", dict(newHub="USB48", offline="B", reconnect=True),
     ini=["A", "B"], routes=["A", "B"], list=["A", "B"], editor=["A", "B"])
case(36, "retry", dict(iniMissing=True, sameRevision=True, restartResults=[False, True], polls=3),
     iniRestored=True, status=["error", "applied", "applied"], restarts=2)
case(37, "empty", dict(hub=["online-empty", "unreachable"], neighbour="busy"),
     states=["empty", "unavailable"], neighbourStops=0, restarts=0)
case(38, "rename", dict(old="hub1", new="hub2", imports=2, assignments=["A:vpn", "B:direct"]),
     assignments=["A:vpn", "B:direct"], backup=True, duplicates=0)
for field in ["serial", "port", "model"]:
    case(39, field, dict(changed=field, sameName=True), allowed=False, review=True)
case(40, "views", dict(token="X", grant="A", revoke="A"),
     tokenView=[[], ["A"], []], profileA=[[], ["X"], []], profileB=[[], [], []])
case(41, "selection", dict(order=["A", "B"], select="B", afterRefresh=["B", "A"]),
     changed=["B"], selected="B", unchanged=["A"])
case(42, "batch", dict(targets=["A", "B"], conflict="B", cleanupRejected=True),
     preview=["A", "B"], applied=["A"], conflicts=["B"], historyLost=0)
for variant in ["valid", "signature", "hash", "path", "version"]:
    case(43, variant, dict(package=variant), accepted=variant == "valid", updaterStarts=int(variant == "valid"))
case(44, "schedule", dict(group=["A", "B"], cancel="B", offline="A", retry="A"),
     installed=["A"], results={"A":"success", "B":"cancelled"}, earlyStarts=0)
case(45, "busy", dict(active=True, release=60, exit=65),
     downloaded=True, changesBeforeRelease=0, uac=0, registrationChanged=False, rightsChanged=False)
case(46, "failedStart", dict(before="v1", target="v2", fail="startup"),
     running="v1", service=True, client=True, causeLogged=True)
for role in ["server", "console"]:
    case(47, role, dict(role=role), components=[role], started=True, clientServices=0)
for agent in [True, False]:
    case(47, "system"+str(agent), dict(role="client", agent=agent),
         started=True, mode="LocalSystem", agentServices=int(agent), serverServices=0,
         accountChoice=False, passwordPrompts=0)
case(48, "gpo", dict(actions=["installA", "installB", "installB", "removeB", "removeA"]),
     profileCounts=[1,2,2,1,0], runtime=[True, True, True, True, False], survivingA=True)
case(49, "refresh", dict(rows=200, polls=3, selected="pc91", widths=[90, 110], order=[1, 0], search="pc9"),
     selectedAfterPoll=["pc91"]*3, widths=[90, 110], order=[1, 0], search="pc9", idleBusy=False)
case(50, "restore", dict(actions=["snapshot", "dnsSwitch", "restore", "switchBack"], pending=["e1"]),
     writers=[1,1,1,1], events=["e1"], registrationsLost=0, rightsChanged=False)
case(51, "hour", dict(agents=200, devices=160, networks=150, seconds=3600, reconnect=True),
     agents=200, devices=160, networks=150, reconnect=True, lost=0)
case(52, "release", dict(required=["exe", "msi", "update", "console", "html"]),
     inspected=["exe", "msi", "update", "console", "html"], distinctVersions=1, badHashes=0,
     badSignatures=0, rollback=True)
case(53, "regression", dict(required=["native", "powershell"]),
     executed=["native", "powershell"], failed=0, unexplainedSkips=0)
for mode, network in [("direct","direct"), ("named","vpn"), ("unset","unchanged"), ("Amnezia","Amnezia")]:
    case(54, mode, dict(mode=mode, owner="A", other="B"), foreignUse=False, network=network, amneziaStops=0)
case(55, "repeat", dict(launches=2, switchUser=True, original="A"),
     instances=1, prompts=1, timerResets=0)
case(56, "upgrade", dict(previous="0.8.23"), rightsDelta=0, vpnChanged=False, registrationChanged=False,
     timerResets=0, lostEvents=0)
case(57, "lock", dict(lock="agent", actions=["cancel", "release", "retry"]),
     code="DC-LOCK", elapsedVisible=True, changesBeforeRetry=0, retry=True)
case(58, "profile", dict(existing="A", mode="personal", install="B"),
     code="DC-PROFILE", passwordPrompts=0, changes=0, deleted=[])
case(59, "errors", dict(failures=["accessDenied", "profileConflict", "serviceStart"]),
     reasons=["accessDenied", "profileConflict", "serviceStart"], logsOpened=3, recoveryActions=3, leakedSecrets=0)
case(60, "silent", dict(gpo=True, failures=["conflict", "server", "dfs"]),
     dialogs=0, reasons=["conflict", "server", "dfs"], conflictSuccess=False)
case(61, "uac", dict(existing="A", selected="B", elevated="C", installs=2, active="A"),
     profiles=["A","B"], grantsB=[], serviceStops=0, interrupted=[])
for reason in ["declined", "busy", "gpo"]:
    case(62, reason, dict(mode="personal", request="B", condition=reason),
         mode="personal", activeA=True, deferredReason=reason, changes=0)
for fail in [False, True]:
    case(63, "switch"+str(fail), dict(mode="personal", confirmed=True, fail=fail),
         mode="personal" if fail else "SYSTEM", working=["A"] if fail else ["A", "B"], rollbackVerified=fail)
case(64, "switch", dict(owner="A", current="B", token="X"),
     clientUse=False, providerUse=False, extended=False, disconnected=False, vpnChanged=False)
case(65, "remove", dict(profiles=["A", "B"], actions=["editB", "updateB", "removeB"]),
     profiles=["A"], changedA=[], runtime=True, duplicates=0)
case(66, "orphan", dict(profileDeleted=True, cleanup=False),
     classification="orphan", deleted=[], serviceChanges=0)

for account, identity in [("domain", "OSNOVA\\a.nikitin"), ("local", "a.nikitin")]:
    case(67, account, dict(identity=identity, endpoint="hub.1"),
         use=["USE,hub.1,a.nikitin\\"], confirmed=True)
for reply in ["FAILED", "timeout"]:
    for state in ["YOU", "NO ONE", "OTHER"]:
        case(68, reply+"-"+state.replace(" ", ""), dict(reply=reply, state=state),
             operations=["USE", "DEVICE INFO"], confirmed=state == "YOU")
for number, version in [(69, "5.5.4"), (70, "5.8.7")]:
    for agent in [True, False]:
        case(number, "agent"+str(agent), dict(version=version, agent=agent, login="A"),
             version=version, mode="LocalSystem", agent=agent, passwordPrompts=0,
             accountChoice=False, originalClientOwner="A", confirmed=True, released=True)
