from symbolic_state import SymbolicState

class PathExplorer:

    def __init__(self, interpreter):
        self.interpreter = interpreter
        # Lowered limits for large-scale stability on big APKs
        self.max_states = 20
        self.max_depth = 100

    def explore_cfg(self, cfg, instructions, method_name):
        # Initialize with the first PC and a fresh state
        states = [(0, SymbolicState())]
        finished = []
        depth = 0

        while states and depth < self.max_depth:
            new_states = []

            for pc, state in states:
                # Update the state's internal PC for history tracking
                state.pc = pc 

                if pc >= len(instructions):
                    finished.append(state)
                    continue

                instr = instructions[pc]

                # Execute instruction and get potential next states (branches)
                results = self.interpreter.execute(instr, state, method_name)

                # Get next program counters from the CFG
                next_blocks = cfg.get(pc, [])

                for s in results:
                    if not s.is_feasible():
                        continue

                    # If the interpreter created multiple states (a branch),
                    # we map them to the corresponding CFG targets
                    for i, nb in enumerate(next_blocks):
                        # Ensure we don't exceed the number of states generated
                        if i < len(results):
                            new_states.append((nb, results[i].clone()))
                        else:
                            new_states.append((nb, s.clone()))

            # Prevent state explosion (Memory Guard)
            if len(new_states) > self.max_states:
                new_states = new_states[:self.max_states]

            states = new_states
            depth += 1

        return finished
