import angr
import claripy
import logging
from analysis_summary import summary

logging.getLogger("angr").setLevel(logging.ERROR)


class NativeSymbolicExecutor:

    def analyze(self, so_file):

        print("\n[+] Starting symbolic execution of native library:", so_file)

        # record library in summary
        summary.add_native(so_file)

        try:

            project = angr.Project(so_file, auto_load_libs=False)

        except Exception as e:

            print("[!] Failed to load library:", e)
            return

        # symbolic input buffer
        input_len = 32
        sym_input = claripy.BVS("input", 8 * input_len)

        state = project.factory.entry_state()

        # store symbolic input in memory
        state.memory.store(0x100000, sym_input)

        # constrain input to printable characters
        for i in range(input_len):

            byte = sym_input.get_byte(i)

            state.solver.add(byte >= 0x20)
            state.solver.add(byte <= 0x7e)

        simgr = project.factory.simulation_manager(state)

        print("[+] Exploring native execution paths...")

        try:

            simgr.explore(find=self.is_success, avoid=self.is_failure)

        except Exception as e:

            print("[!] Symbolic exploration error:", e)
            return

        if simgr.found:

            found = simgr.found[0]

            solution = found.solver.eval(sym_input, cast_to=bytes)

            try:
                solution = solution.decode(errors="ignore")
            except:
                pass

            print("\n🎉 SECRET FOUND:", solution)

            summary.add_result("Native secret: " + str(solution))

        else:

            print("[-] Secret not discovered")

    # detect success condition
    def is_success(self, state):

        try:

            output = state.posix.dumps(1)

            if b"Success" in output or b"Correct" in output:
                return True

        except:
            pass

        return False

    # detect failure condition
    def is_failure(self, state):

        try:

            output = state.posix.dumps(1)

            if b"Wrong" in output or b"Error" in output:
                return True

        except:
            pass

        return False

