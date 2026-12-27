// Test only, loaded with `node --import`: makes os.userInfo().homedir return $TW_TEST_HOME, so the proxy's fixed
// secrets folder (~/.taintwall under the real home) is a temp folder in tests. Nothing in taintwall reads this.
import os from "node:os";
import { syncBuiltinESMExports } from "node:module";

const home = process.env.TW_TEST_HOME;
if (home) {
  const real = os.userInfo;
  os.userInfo = (opts) => ({ ...real(opts), homedir: home });
  syncBuiltinESMExports();
}
