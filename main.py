import sys
import json
import os
from concurrent.futures import ThreadPoolExecutor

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


def analyze_method_parallel(method_data):
    """Helper function to execute symbolic execution in parallel"""
    name, method_obj = method_data
    interpreter = DalvikInterpreter()
    explorer = PathExplorer(interpreter)
    cfg_builder = CFGAnalyzer()
    
    cfg, instructions = cfg_builder.build_cfg(method_obj)
    if not instructions:
        return []
    
    print(f"[+] Analyzing Method: {name}")
    return explorer.explore_cfg(cfg, instructions, name)


def main():

    if len(sys.argv) < 2:
        print("Usage: python3 main.py <apk>")
        return

    apk_path = sys.argv[1]
    cache_file = f"{apk_path}.cache.json"

    # ---------------- APK Analysis ----------------

    analyzer = APKAnalyzer(apk_path)
    a, d, dx = analyzer.analyze()
    summary.package = a.get_package()

    # ---------------- Entry Points & Call Graph (Cached) ----------------
    
    if os.path.exists(cache_file):
        print("\n[*] Loading reachability map from cache...")
        with open(cache_file, 'r') as f:
            reachable_methods = set(json.load(f))
    else:
        entry = EntryPointDetector(apk_path)
        entry_points = entry.get_entry_points()

        print("\n[+] Entry Points:")
        for e in entry_points:
            print("   ", e)
            summary.add_entry(e)

        print("\n[*] Building call graph... (This may take a while, but will be cached for next time)")
        callgraph = CallGraphAnalyzer(dx)
        reachable_list = list(callgraph.get_reachable_methods(entry_points))
        
        # Save to cache so future runs are instant
        with open(cache_file, 'w') as f:
            json.dump(reachable_list, f)
        
        reachable_methods = set(reachable_list)

    # ---------------- Symbolic Engine (Parallel Execution) ----------------

    selector = MethodSelector()
    vuln = VulnerabilityDetector()
    
    print("\n--- Dalvik Symbolic Execution ---")
    
    # Gather all methods that need to be analyzed
    tasks = []
    for m in dx.get_methods():
        method_obj = m.get_method()
        name = str(method_obj)

        if name in reachable_methods and hasattr(method_obj, "get_code") and method_obj.get_code() is not None:
            if selector.is_interesting(name):
                summary.add_method(name)
                tasks.append((name, method_obj))

    print(f"[*] Found {len(tasks)} interesting methods. Starting parallel execution using {os.cpu_count() or 4} threads...")

    # Execute analysis in parallel (Thread pool ensures Androguard objects don't crash)
    with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as executor:
        all_results = list(executor.map(analyze_method_parallel, tasks))

    # Process results sequentially to avoid race conditions in the summary output
    for states in all_results:
        if states:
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
