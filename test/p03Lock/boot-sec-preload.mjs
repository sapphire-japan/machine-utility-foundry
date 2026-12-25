// Preload for test/walLock.test.ts ((c6), Windows). The lock reads this machine's boot time as the wall clock minus
// os.uptime(), rounded to a second. Between two readings that second could differ by one although no clock was set:
// the two clocks are read one after the other and tick apart, so the difference moves a little (38 ms on the PC this
// was written on, where 11 million readings gave one second only; it differs when that span crosses a half second,
// and more easily where os.uptime() comes in whole seconds, which was not looked for). This preload takes that away
// for the process that loads it: os.uptime() answers so that the boot time reads as exactly P03_BOOT_SEC, every time.
// The quarter second keeps the reading away from the rounding edge.
// build-33 ((c7)): P03_BOOT_MS puts the reading another number of milliseconds past the whole second. 750 is past the
// half: read to the nearest second it is the next second, cut off it is not.
import { syncBuiltinESMExports } from "node:module";
import os from "node:os";

const bootMs = Number(process.env.P03_BOOT_SEC) * 1000 + Number(process.env.P03_BOOT_MS ?? 250);
if (!Number.isFinite(bootMs)) throw new Error("boot-sec-preload: P03_BOOT_SEC is not a number");
os.uptime = () => (Date.now() - bootMs) / 1000;
syncBuiltinESMExports();
