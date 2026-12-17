// Preload for test (P13-1, 05zzp): the wall clock is set back while a lock call waits. From the first Date.now()
// after the file named by P02_CLOCK_BACK_FLAG exists, 100 ms later (by a clock that only goes forward), Date.now()
// is 10 minutes behind and stays so. Timers and performance.now() are untouched.
import { existsSync } from "node:fs";

const flag = process.env.P02_CLOCK_BACK_FLAG;
const realNow = Date.now.bind(Date);
let armedAt = null;
Date.now = () => {
  if (armedAt === null && flag && existsSync(flag)) armedAt = performance.now();
  return armedAt !== null && performance.now() - armedAt > 100 ? realNow() - 600_000 : realNow();
};
