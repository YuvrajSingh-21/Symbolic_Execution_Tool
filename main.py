import sys

from apk_analyzer import APKAnalyzer
from instruction_parser import InstructionParser
from path_explorer import PathExplorer
from cfg_analyzer import CFGAnalyzer
from callgraph_analyzer import CallGraphAnalyzer

from entry_points import EntryPointDetector
from method_selector import MethodSelector
from vulnerability_detector import VulnerabilityDetector
from analysis_summary import summary

from native_loader import NativeLoader
from native_symbolic import NativeSymbolicExecutor
from jni_detector import JNIDetector
from dalvik_interpreter import DalvikInterpreter


def main():

    if len(sys.argv) < 2:
        print("Usage: python3 main.py <apk>")
        return

    apk_path = sys.argv[1]

    # ---------------- APK Analysis ----------------

    analyzer = APKAnalyzer(apk_path)
    a, d, dx = analyzer.analyze()
    summary.package = a.get_package()

    # ---------------- Entry Points ----------------

    entry = EntryPointDetector(apk_path)
    entry_points = entry.get_entry_points()

    print("\n[+] Entry Points:")

    for e in entry_points:
        print("   ", e)
        summary.add_entry(e)

    # ---------------- Call Graph ----------------

    callgraph = CallGraphAnalyzer(dx)
    reachable_methods = callgraph.get_reachable_methods(entry_points)

    # ---------------- Symbolic Engine ----------------

    interpreter = DalvikInterpreter()
    explorer = PathExplorer(interpreter)

    selector = MethodSelector()
    vuln = VulnerabilityDetector()
    cfg_builder = CFGAnalyzer()

    print("\n--- Dalvik Symbolic Execution ---")

    for m in dx.get_methods():

        method = m.get_method()
        name = str(method)

        # Only analyze reachable methods
        if name not in reachable_methods:
            continue

        # Skip external methods
        if not hasattr(method, "get_code"):
            continue

        if method.get_code() is None:
            continue

        # Filter irrelevant methods
        if not selector.is_interesting(name):
            continue

        print("\n[+] Analyzing Method:", name)
        summary.add_method(name)

        cfg, instructions = cfg_builder.build_cfg(method)

        if not instructions:
            continue

        states = explorer.explore_cfg(cfg, instructions, name)

        vuln.analyze_constraints(states)

    # ---------------- Native Analysis ----------------

    print("\n--- Native Analysis ---")

    jni = JNIDetector()
    natives = jni.find_native_methods(dx)

    for n in natives:
        print("[+] Native method:", n)

    loader = NativeLoader()
    libs = loader.extract_native_libs(apk_path)
    executor = NativeSymbolicExecutor()

    for lib in libs:
        summary.add_native(lib)
        executor.analyze(lib)

    summary.print_summary()
    summary.print_input_details()

if __name__ == "__main__":
    main()
