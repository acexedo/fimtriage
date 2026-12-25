/** Start the engine inside a Python runtime. Returns a function that calls it. */
export function start(py, files) {
  py.FS.ignorePermissions = true // the tool runs as root on a real computer
  for (const [path, text] of Object.entries(files)) { const full = `/app/${path}`; py.FS.mkdirTree(full.slice(0, full.lastIndexOf('/'))); py.FS.writeFile(full, text) }
  const run = py.runPython(`
import json, sys, types
y = types.ModuleType("yaml"); y.safe_load = json.load; sys.modules["yaml"] = y
sys.path[:0] = ["/app", "/app/demo"]
from machine import Machine
from fimtriage.desk import Refused
machine = Machine("/srv", "/app/rules.yaml")
desk = machine.night()
def run(name, args):
    try:
        return json.dumps(getattr(machine if name in ("files", "edit", "trick") else desk, name)(**json.loads(args)))
    except Refused as e:
        return json.dumps({"error": str(e)})
run`)
  return (name, args) => JSON.parse(run(name, JSON.stringify(args)))
}
