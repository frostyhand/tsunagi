"""Every order of events, not only the cases of the corpus (the section "The model" in SPEC.md).

One customer, one agent, one store and a network. The agent has sent an order and got no answer. From there the model takes
every step that can come next, in every order, until no new situation turns up. The network may lose, delay, repeat and
reorder every message, without limit. What the agent and the store do is not written down a second time here: at every step
the model builds a case, signs it with the corpus's test keys and asks reader.py.

    python3 tools/order_late_arrival/model.py          what holds at each of the eight kinds of store
    python3 tools/order_late_arrival/model.py --wrong  the shortest story in which each wrong reader does damage
"""
import collections
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import build_corpus as b  # noqa: E402
import reader  # noqa: E402

# A situation. seen, back: which answers the agent holds, and which are on their way to it. toward: which messages are on
# their way to the store. A message stays there once it is sent: it can arrive again, much later, or never. queue is where the
# request is: None (on its way), "lost" (gone for good, until the agent sends it again), or the clock at which it came in.
S = collections.namedtuple("S", "wanted told second seen back toward queue clock record")
# the clock of the store: the last second of the request ("until"), or later
NOW = {0: b.UNTIL, 1: b.LATE}
ANSWERS = {"receipt": b.receipt(b.EARLY), "accepted": b.lookup("accepted", b.EARLY), "canceled": b.canceled(b.EARLY),
           **{"%s %d" % (w, c): b.lookup(w, NOW[c]) for w in ("none", "running") for c in NOW}}
# told the customer something that is not so, or two orders for one wish, or an order sent after the customer said no
DAMAGE = ("the customer was told that nothing was bought, and there is an order", "two orders for one wish",
          "the customer was told that it was bought, and there is no order", "an order goes out after the withdrawal")


class Model:
    def __init__(self, read, kept, can_ask, can_cancel, ends_at_the_door=False):
        self.read, self.kept, self.can_ask, self.can_cancel, self.door = read, kept, can_ask, can_cancel, ends_at_the_door
        self.known = {}

    def ask_reader(self, key, build):
        if key not in self.known:
            self.known[key] = self.read(build())
        return self.known[key]

    def agent(self, s):
        return self.ask_reader(("agent", s.wanted, s.seen), lambda: b.agent(
            "stands" if s.wanted else "withdrawn", [("timeout", b.UNTIL)], [ANSWERS[a] for a in sorted(s.seen)],
            self.kept, self.can_ask, self.can_cancel))

    def store(self, s, kind, clock):
        record = () if s.record == "none" else ((b.KEY, b.ITEMS, s.record),)
        build = (lambda: b.order(NOW[clock], record, kept=self.kept)) if kind == "order" else (lambda: b.cancel(NOW[clock], record))
        return self.ask_reader(("store", kind, clock, s.record), build)["next"]

    def steps(self, s):
        """Everything that can happen next: (what happens, the situation after it)."""
        def back(what, answer, t=s):
            return what, t._replace(back=t.back | {answer})

        def reading(t):
            return "%s %d" % (t.record, t.clock) if t.record in ("none", "running") else t.record

        if s.wanted:
            yield "the customer withdraws", s._replace(wanted=False)
        if s.clock == 0:
            yield "the end written in the request passes", s._replace(clock=1)
        for a in sorted(s.back - s.seen):
            yield "the agent gets the answer '%s'" % a.split()[0], s._replace(seen=s.seen | {a})
        # the agent does what the reader says; an order under a new key is a story of its own
        do = "nothing" if s.second else self.agent(s)["next"]
        if do in ("same_key_only", "send"):
            if not s.wanted:
                yield DAMAGE[3], None
            if s.queue == "lost":
                yield "the agent sends the same request again", s._replace(queue=None)
            if self.can_ask:
                yield "the agent asks", s._replace(toward=s.toward | {"ask"})
        elif do == "new_order":
            yield "the agent orders under a new key", s._replace(second=True)
        elif do in ("tell_bought", "tell_not_bought"):
            yield "the agent tells the customer: %s" % do[5:].replace("_", " "), s._replace(told=do[5:])
        elif do != "nothing":
            if s.told == "nothing":
                yield "the agent tells the customer: open", s._replace(told="open")
            if do in ("cancel", "ask"):
                yield "the agent %ss" % do, s._replace(toward=s.toward | {do})
        # the store
        if "ask" in s.toward:
            yield back("the store reads its record", reading(s))
        if s.queue is None:
            yield "the request comes in at the store's door and waits", s._replace(queue=s.clock)
            yield "the request is lost for good", s._replace(queue="lost")
        elif s.queue != "lost":
            does = self.store(s, "order", s.queue if self.door else s.clock)
            if does == "take":
                yield "the store takes the request out of its queue", s._replace(record="running")
            elif does == "first_answer":
                yield back("the store gets the request again and repeats its answer", "receipt")
        if s.record == "running":
            yield back("the store accepts the order", "receipt", s._replace(record="accepted"))
        if "cancel" in s.toward:
            does = self.store(s, "cancel", s.clock)
            if does == "close_key":
                yield back("the store cancels the key", "canceled", s._replace(record="canceled"))
            else:
                yield back("the store answers the cancel", "running %d" % s.clock if does == "say_running" else does[4:])

    @staticmethod
    def damage(s):
        orders = (s.record == "accepted") + s.second
        if s.told == "not_bought" and s.record == "accepted":
            return DAMAGE[0]
        if orders > 1:
            return DAMAGE[1]
        if s.told == "bought" and s.record != "accepted":
            return DAMAGE[2]
        return None

    def explore(self):
        """All situations with the ones that follow each, and the shortest story that ends in damage (or None)."""
        start = S(True, "nothing", False, frozenset(), frozenset(), frozenset(), None, 0, "none")
        came, after, todo, story = {start: None}, {}, collections.deque([start]), None
        while todo:
            s = todo.popleft()
            after[s] = []
            for what, t in self.steps(s):
                bad = what if t is None else self.damage(t)
                if bad:
                    if story is None:
                        story, at = [what, bad] if t is not None else [bad], s
                        while came[at]:
                            story.insert(0, came[at][0])
                            at = came[at][1]
                    continue
                if t != s:
                    after[s].append(t)
                    if t not in came:
                        came[t] = (what, s)
                        todo.append(t)
        return after, story


def reaches(after, goal):
    """The situations from which a situation in goal can still come about."""
    before = collections.defaultdict(list)
    for s, ts in after.items():
        for t in ts:
            before[t].append(s)
    got, todo = set(goal), list(goal)
    while todo:
        for s in before[todo.pop()]:
            if s not in got:
                got.add(s)
                todo.append(s)
    return got


def judge(read, kept, can_ask, can_cancel, **kw):
    m = Model(read, kept, can_ask, can_cancel, **kw)
    after, story = m.explore()
    may_buy = reaches(after, {s for s in after if s.record == "accepted"})
    # What the agent can know: everything it was told, said and sent is the same in many situations, and it cannot tell them
    # apart. It knows that this will never be an order when that is so in every one of them.
    alike = collections.defaultdict(list)
    for s in after:
        alike[(s.wanted, s.told, s.second, s.seen, s.toward)].append(s)
    loose = late = 0
    for same in alike.values():
        says = m.agent(same[0])["outcome"]
        never, bought = all(s not in may_buy for s in same), all(s.record == "accepted" for s in same)
        loose += (says == "never" and not never) or (says == "accepted" and not bought)
        late += says == "open" and (never or bought)
    ended = reaches(after, {s for s in after if s.told in ("bought", "not_bought")})
    said_no = [s for s in after if not s.wanted and not s.second]
    return {"situations": len(after), "steps": sum(map(len, after.values())), "story": story, "views": len(alike), "loose": loose,
            "late": late, "stuck": sum(s not in ended for s in said_no),
            "sure_no": sum(m.agent(v[0])["outcome"] == "never" for v in alike.values())}


STORES = [(k, a, c) for k in (True, False) for a in (True, False) for c in (True, False)]


def name(k, a, c):
    return "%-13s %-8s %-9s" % ("keeps the end" if k else "-", "read" if a else "-", "cancel" if c else "-")


def main(argv):
    if argv == ["--wrong"]:
        import selftest
        for what, story in selftest.stories():
            print("\n%s" % what)
            for i, line in enumerate(story or ["no damage at any store"]):
                print("  %2d  %s" % (i + 1, line))
        return 0
    if argv:
        print(__doc__, file=sys.stderr)
        return 2
    print("the store offers                situations   steps  damage  views  too much  too little  can say no  open for ever")
    bad = 0
    for st in STORES:
        r = judge(reader.read, *st)
        bad += bool(r["story"] or r["loose"] or r["late"])
        print("%s %10d %7d  %6s  %5d  %8d  %10d  %10s  %13s" % (
            name(*st), r["situations"], r["steps"], "yes" if r["story"] else "none", r["views"], r["loose"], r["late"],
            "yes" if r["sure_no"] else "never", "possible" if r["stuck"] else "no"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
