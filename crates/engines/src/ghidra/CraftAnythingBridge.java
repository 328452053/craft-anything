// Craft Anything headless bridge for Ghidra (our own clean-room implementation).
//
// Run as a Ghidra post-script: analyzeHeadless ... -postScript CraftAnythingBridge.java <descriptor>
//
// It opens a loopback TCP socket, writes {"host","port"} to the endpoint file named in the
// descriptor, accepts exactly one client, and answers newline-delimited JSON requests. Every
// request must carry the run token from the descriptor; the token is compared in constant time.
// The saved analysis is opened -readOnly: a function made on demand (code the analysis never made a
// function, e.g. reached only through tables of pointers) lives in memory for this run and is never
// saved. This file names no third-party product and copies no code.
//
// Protocol:
//   request:  {"id":<int>,"token":"<hex>","method":"<name>","params":{...}}
//   response: {"id":<int>,"ok":true,"result":<json>} | {"id":<int>,"ok":false,"error":{"code","message"}}
//
// Methods: ping, shutdown, native_functions_list, native_function_address, native_function_pseudocode.
//
//@category CraftAnything

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.lang.OperandType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TimeoutTaskMonitor;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;

public class CraftAnythingBridge extends GhidraScript {

    /** How long making a function on demand may take before the bridge gives up. */
    private static final long CREATE_SECONDS = 60;

    private String token = "";
    /** Entry points of the functions this run made on demand. */
    private final Set<Address> made = new HashSet<>();
    private DecompInterface decompiler;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println("CraftAnythingBridge: missing descriptor path");
            return;
        }
        String descriptorText = new String(Files.readAllBytes(Paths.get(args[0])), StandardCharsets.UTF_8);
        this.token = jsonString(descriptorText, "token");
        String endpointPath = jsonString(descriptorText, "endpoint_path");

        decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);

        // Loopback only; port chosen by the OS.
        ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
        try {
            int port = server.getLocalPort();
            writeEndpoint(endpointPath, port);
            server.setSoTimeout(300000); // never block forever waiting for the one client
            Socket client = server.accept();
            serve(client);
        } finally {
            server.close();
            if (decompiler != null) {
                decompiler.dispose();
            }
        }
    }

    private void serve(Socket client) throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(client.getInputStream(), StandardCharsets.UTF_8));
        BufferedWriter out = new BufferedWriter(new OutputStreamWriter(client.getOutputStream(), StandardCharsets.UTF_8));
        String line;
        while ((line = in.readLine()) != null) {
            if (line.trim().isEmpty()) {
                continue;
            }
            long id = jsonLong(line, "id", 0);
            String reqToken = jsonString(line, "token");
            String method = jsonString(line, "method");
            if (!tokensMatch(reqToken, this.token)) {
                writeError(out, id, "bad_input", "bad token");
                break; // close on a bad token
            }
            if ("shutdown".equals(method)) {
                writeResult(out, id, "{\"shutdown\":true,\"temporary_project\":true}");
                break;
            }
            try {
                String result = dispatch(method, line);
                if (result == null) {
                    writeError(out, id, "not_found", "no such item");
                } else {
                    writeResult(out, id, result);
                }
            } catch (NotFound e) {
                writeError(out, id, "not_found", e.getMessage());
            } catch (Exception e) {
                writeError(out, id, "bridge_error", safe(e.getMessage()));
            }
        }
        client.close();
    }

    /** A lookup that found nothing; the message says why. */
    private static final class NotFound extends Exception {
        NotFound(String why) {
            super(why);
        }
    }

    private String dispatch(String method, String line) throws NotFound {
        if ("ping".equals(method)) {
            return "{\"name\":\"CraftAnything bridge\",\"provider\":{\"id\":\"ghidra\",\"version\":\""
                + jsonEscape(ghidra.framework.Application.getApplicationVersion())
                + "\"},\"read_only\":true,\"analysed\":true,\"analysis_cut_short\":false,\"target\":{\"name\":\""
                + jsonEscape(currentProgram.getName()) + "\",\"image_base\":\"0x"
                + Long.toHexString(currentProgram.getImageBase().getOffset()) + "\"}}";
        }
        if ("native_functions_list".equals(method)) {
            StringBuilder sb = new StringBuilder("{\"functions\":[");
            FunctionManager fm = currentProgram.getFunctionManager();
            boolean first = true;
            for (Function f : fm.getFunctions(true)) {
                if (!first) sb.append(",");
                first = false;
                sb.append("{\"name\":\"").append(jsonEscape(f.getName())).append("\",\"address\":\"0x")
                  .append(f.getEntryPoint().toString()).append("\"}");
            }
            sb.append("]}");
            return sb.toString();
        }
        if ("native_function_address".equals(method)) {
            String name = jsonString(line, "function");
            Function f = findByName(name);
            if (f == null) return null;
            return "{\"name\":\"" + jsonEscape(f.getName()) + "\",\"address\":\"0x" + f.getEntryPoint().toString() + "\"}";
        }
        if ("native_function_pseudocode".equals(method)) {
            Function f = resolveFunction(line);
            if (f == null) {
                Address a = addressOf(jsonString(line, "address"));
                if (a == null) return null;
                f = createFunctionAt(a);
                made.add(f.getEntryPoint());
            }
            boundJumpTables(f);
            DecompileResults results = decompiler.decompileFunction(f, 0, monitor);
            String c = results != null && results.getDecompiledFunction() != null
                ? results.getDecompiledFunction().getC() : null;
            if (c == null) {
                throw new IllegalStateException("the decompiler gave no result: " + safe(results == null ? null : results.getErrorMessage()));
            }
            String sig = results.getDecompiledFunction().getSignature();
            return "{\"name\":\"" + jsonEscape(f.getName()) + "\",\"address\":\"0x" + f.getEntryPoint().toString()
                + "\",\"signature\":\"" + jsonEscape(sig == null ? "" : sig) + "\",\"pseudocode\":\"" + jsonEscape(c)
                + "\",\"created\":" + made.contains(f.getEntryPoint()) + "}";
        }
        return null;
    }

    private Function resolveFunction(String line) {
        Address a = addressOf(jsonString(line, "address"));
        if (a != null) {
            Function f = currentProgram.getFunctionManager().getFunctionContaining(a);
            if (f != null) return f;
        }
        String name = jsonString(line, "function");
        return findByName(name);
    }

    private Address addressOf(String addr) {
        if (addr == null || addr.isEmpty()) return null;
        try {
            return currentProgram.getAddressFactory().getAddress(addr.replaceFirst("^0x", ""));
        } catch (Exception e) {
            return null;
        }
    }

    // The quick analysis never made a function here (e.g. code reached only through tables of
    // pointers): disassemble from the address and make one, bounded in time. In memory only.
    private Function createFunctionAt(Address a) throws NotFound {
        MemoryBlock block = currentProgram.getMemory().getBlock(a);
        if (block == null || !block.isExecute() || !block.isInitialized()) {
            throw new NotFound("the address is not in executable memory");
        }
        TimeoutTaskMonitor limit = TimeoutTaskMonitor.timeoutIn(CREATE_SECONDS, TimeUnit.SECONDS, monitor);
        int tx = currentProgram.startTransaction("Craft Anything: function on demand");
        Function f = null;
        try {
            if (currentProgram.getListing().getInstructionAt(a) == null) {
                new DisassembleCommand(a, null, true).applyTo(currentProgram, limit);
            }
            if (currentProgram.getListing().getInstructionAt(a) == null) {
                throw new NotFound(limit.didTimeout() ? "disassembling took longer than " + CREATE_SECONDS + " seconds"
                    : "Ghidra could not disassemble code at this address");
            }
            CreateFunctionCmd cmd = new CreateFunctionCmd(a);
            if (cmd.applyTo(currentProgram, limit)) f = cmd.getFunction();
            if (f == null) {
                throw new NotFound(limit.didTimeout() ? "making a function took longer than " + CREATE_SECONDS + " seconds"
                    : "Ghidra could not make a function at this address (" + safe(cmd.getStatusMsg()) + ")");
            }
            return f;
        } finally {
            currentProgram.endTransaction(tx, f != null);
        }
    }

    // A jump on a byte through a table of 32-bit offsets with no bounds check (`movzx` a byte,
    // `lea` the table, `movsxd` an entry, `add`, `jmp reg`; Rust's async state machines do this):
    // the decompiler can't tell where the table ends, reads 256 entries, follows the ones that land
    // inside other functions and the decompile grows without end (#1715). Give it the table's real
    // targets, the way a person overrides a switch, before decompiling. Guarded tables only get
    // their targets added, so the code behind them joins the body and its own tables are found.
    // Visual C++'s two-level switches (`twoLevelBefore`) get the same (#2985).
    // In memory for this run, like a function made on demand.
    private void boundJumpTables(Function f) {
        TimeoutTaskMonitor limit = TimeoutTaskMonitor.timeoutIn(CREATE_SECONDS, TimeUnit.SECONDS, monitor);
        Listing listing = currentProgram.getListing();
        Set<Address> seen = new HashSet<>();
        int tx = currentProgram.startTransaction("Craft Anything: bound jump tables");
        boolean done = false;
        try {
            // Each round can add code with more tables in it; a few rounds cover real functions.
            for (int round = 0; round < 16 && !limit.isCancelled(); round++) {
                boolean grew = false;
                // Collected first: disassembling the targets changes the listing being walked.
                List<Instruction> jumps = new ArrayList<>();
                for (Instruction i : listing.getInstructions(f.getBody(), true)) {
                    FlowType flow = i.getFlowType();
                    if (flow.isComputed() && flow.isJump() && !flow.isConditional() && (i.getOperandType(0) & OperandType.REGISTER) != 0
                        && seen.add(i.getAddress())) {
                        jumps.add(i);
                    }
                }
                for (Instruction jmp : jumps) {
                    if (limit.isCancelled()) break;
                    Dispatch d = twoLevelBefore(jmp);
                    if (d == null) d = dispatchBefore(jmp);
                    if (d == null) continue;
                    List<Address> targets = d.entries == 0 ? tableTargets(f, jmp.getAddress(), d.table) : twoLevelTargets(f, jmp.getAddress(), d);
                    if (targets.isEmpty()) continue;
                    for (Address t : targets) {
                        jmp.addOperandReference(0, t, RefType.COMPUTED_JUMP, SourceType.USER_DEFINED);
                        if (listing.getInstructionAt(t) == null) {
                            new DisassembleCommand(t, null, true).applyTo(currentProgram, limit);
                        }
                    }
                    if (!d.guarded) {
                        new JumpTable(jmp.getAddress(), new ArrayList<>(targets), true, 0).writeOverride(f);
                        println("Craft Anything: bounded the jump table at " + jmp.getAddress() + " to " + targets.size() + " entries");
                    }
                    grew = true;
                }
                if (!grew) break;
                CreateFunctionCmd.fixupFunctionBody(currentProgram, f, limit);
            }
            done = true;
        } catch (Exception e) {
            // Best effort: everything is undone and the decompile goes ahead as it would have.
            println("Craft Anything: couldn't bound the jump tables in " + f.getName() + ": " + safe(e.getMessage()));
        } finally {
            currentProgram.endTransaction(tx, done);
        }
    }

    /** A table dispatch: the table's address, and whether a bounds check or mask comes before it. */
    private static final class Dispatch {
        final Address table;
        final boolean guarded;
        /** Two-level only: the table's entries, and how many values the check lets through (0: none seen). */
        int entries;
        long values;

        Dispatch(Address table, boolean guarded) {
            this.table = table;
            this.guarded = guarded;
        }
    }

    // Walks back from `jmp reg` to the `movsxd [base + index*4]`, the `lea` that sets `base` to the
    // table and the `movzx` of a byte into `index`, then two instructions further. A guard bounds
    // that index: an `and` of it, or a `cmp` of it (or of the byte it was loaded from) followed by a
    // conditional jump. Other instructions in between, other conditional jumps too, aren't guards.
    private Dispatch dispatchBefore(Instruction jmp) {
        Listing listing = currentProgram.getListing();
        Register base = null;
        Register index = null;
        Address table = null;
        String loadedFrom = null;
        boolean jumpAfter = false;
        boolean guarded = false;
        int further = -1;
        Instruction i = jmp;
        for (int n = 0; n < 20 && further != 0; n++) {
            if (further > 0) further--;
            i = listing.getInstructionBefore(i.getAddress());
            if (i == null) break;
            FlowType flow = i.getFlowType();
            if (flow.isCall() || flow.isTerminal() || (flow.isJump() && !flow.isConditional())) break;
            if (flow.isConditional()) {
                jumpAfter = true;
                continue;
            }
            String m = i.getMnemonicString();
            if (base == null) {
                if ("MOVSXD".equals(m) && i.toString().contains("*0x4]")) {
                    List<Register> regs = new ArrayList<>();
                    for (Object o : i.getOpObjects(1)) {
                        if (o instanceof Register r) regs.add(r.getBaseRegister());
                    }
                    if (regs.size() != 2) return null;
                    base = regs.get(0);
                    index = regs.get(1);
                }
                continue;
            }
            Register written = i.getRegister(0) == null ? null : i.getRegister(0).getBaseRegister();
            if (table == null && "LEA".equals(m) && base.equals(written)) {
                table = leaTarget(i);
                if (table == null) return null;
            } else if (loadedFrom == null) {
                if (("AND".equals(m) || ("CMP".equals(m) && jumpAfter)) && index.equals(written)) guarded = true;
                if ("MOVZX".equals(m) && index.equals(written) && i.toString().contains("byte ptr")) loadedFrom = i.getDefaultOperandRepresentation(1);
            } else if ("CMP".equals(m) && jumpAfter && loadedFrom.equals(i.getDefaultOperandRepresentation(0))) {
                guarded = true;
            }
            if (table != null && loadedFrom != null && further < 0) further = 2;
        }
        return table != null && loadedFrom != null ? new Dispatch(table, guarded) : null;
    }

    // Visual C++'s switch over many values with few cases: a table of bytes gives each value the
    // number of its entry in a table of 32-bit targets, all counted from the image base (`cmp x`,
    // `ja` or `jae`, `movzx index, byte [base + x + bytes]`, `mov reg, [base + index*4 + table]`,
    // `add reg, base`, `jmp reg`). Ghidra uses the check only while it lets fewer than 256 values
    // through: with more, the 256 a byte can hold look like the closer bound and it reads that many
    // entries (#2985). `base` is often set far away, once for several switches, so nothing is
    // concluded from it here: `twoLevelTargets` checks what the tables say.
    private Dispatch twoLevelBefore(Instruction jmp) {
        Listing listing = currentProgram.getListing();
        Register target = jmp.getRegister(0);
        if (target == null) return null;
        target = target.getBaseRegister();
        Register base = null;
        Register index = null;
        Register added = null;
        // The value being switched on, as the instruction being looked at has it (`place`).
        String value = null;
        long table = 0;
        long bytes = 0;
        long values = 0;
        // 1 at a jump that lets the number it was compared with through too (`ja`), 0 at one that
        // doesn't (`jae`, called JNC here), -1 at any other or at none.
        int equal = -1;
        Instruction i = jmp;
        for (int n = 0; n < 20 && values == 0; n++) {
            i = listing.getInstructionBefore(i.getAddress());
            if (i == null) break;
            FlowType flow = i.getFlowType();
            if (flow.isCall() || flow.isTerminal() || (flow.isJump() && !flow.isConditional())) break;
            String m = i.getMnemonicString();
            if (flow.isConditional()) {
                equal = "JA".equals(m) ? 1 : "JNC".equals(m) ? 0 : -1;
                continue;
            }
            // The jump goes by the last instruction before it that sets the flags.
            int checked = equal;
            if (!m.startsWith("MOV") && !"LEA".equals(m)) equal = -1;
            Object[] from = i.getOpObjects(1);
            Scalar number = from.length > 0 && from[from.length - 1] instanceof Scalar s ? s : null;
            if (value != null) {
                // The check is on the register the bytes are read with, or on what was copied to it.
                if (!value.equals(place(i, 0))) continue;
                if ("CMP".equals(m) && checked >= 0 && number != null) values = number.getUnsignedValue() + checked;
                else if (m.startsWith("MOV")) value = place(i, 1);
                else if (!"CMP".equals(m) && !"TEST".equals(m)) break;
                continue;
            }
            Register written = i.getRegister(0) == null ? null : i.getRegister(0).getBaseRegister();
            if (index == null && added != null && added.equals(written)) {
                // The image base is sometimes set again just for the addition.
                if (!"LEA".equals(m) || !currentProgram.getImageBase().equals(leaTarget(i))) return null;
                base = added;
                continue;
            }
            if (!(index == null ? target : index).equals(written)) continue;
            if (index != null) {
                List<Object> read = new ArrayList<>(Arrays.asList(from));
                if (!"MOVZX".equals(m) || number == null || !i.toString().contains("byte ptr") || !read.remove(base)) return null;
                if (!(read.get(0) instanceof Register x)) return null;
                bytes = number.getUnsignedValue();
                value = x.getBaseRegister().getName();
            } else if ("ADD".equals(m) && added == null && i.getRegister(1) != null) {
                added = i.getRegister(1); // the whole register: half of it isn't the image base
            } else {
                if (!"MOV".equals(m) || number == null || !i.toString().contains("*0x4 + 0x")) return null;
                if (!(from[0] instanceof Register b) || !(from[1] instanceof Register x)) return null;
                if (added == null || (base == null && !added.equals(b.getBaseRegister()))) return null;
                base = b.getBaseRegister();
                index = x.getBaseRegister();
                table = number.getUnsignedValue();
            }
        }
        // The compiler puts the bytes right after the table; a byte can number 256 entries.
        long size = bytes - table;
        if (size <= 0 || size > 4 * 256 || size % 4 != 0) return null;
        Dispatch d = new Dispatch(currentProgram.getImageBase().add(table), values > 0 && values < 256);
        d.entries = (int) size / 4;
        d.values = values;
        return d;
    }

    // What an operand names, to find it again: the whole register, or a place in memory as written.
    private static String place(Instruction i, int operand) {
        Register r = i.getRegister(operand);
        return r == null ? i.getDefaultOperandRepresentation(operand) : r.getBaseRegister().getName();
    }

    // A two-level dispatch's targets, or none when anything disagrees: the bytes must number every
    // entry of the table and nothing else, and every entry must lead to the start of an instruction
    // in this function.
    private List<Address> twoLevelTargets(Function f, Address jmp, Dispatch d) {
        if (d.values > MOST_VALUES) return new ArrayList<>();
        List<Address> targets = new ArrayList<>();
        Memory memory = currentProgram.getMemory();
        try {
            Address bytes = d.table.add(4L * d.entries);
            BitSet numbered = new BitSet();
            for (long k = 0; k < (d.values == 0 ? 256 : d.values); k++) {
                int entry = Byte.toUnsignedInt(memory.getByte(bytes.add(k)));
                // With no check seen, the bytes end where one isn't an entry's number.
                if (d.values == 0 && entry >= d.entries) break;
                numbered.set(entry);
            }
            if (numbered.cardinality() != d.entries || numbered.length() != d.entries) return targets;
            Sweep s = sweep(f, jmp);
            if (s == null) return targets;
            for (int k = 0; k < d.entries; k++) {
                Address t = currentProgram.getImageBase().add(Integer.toUnsignedLong(memory.getInt(d.table.add(4L * k))));
                if (!s.starts.contains(t)) return new ArrayList<>();
                targets.add(t);
            }
        } catch (Exception e) {
            return new ArrayList<>();
        }
        return targets;
    }

    /** The values one two-level switch tells apart at most (a 16-bit value's). */
    private static final int MOST_VALUES = 1 << 16;

    // The table's targets: an entry is the target's offset from the table. The table ends where
    // another one starts (an address a `lea` in this function, or anything else, refers to) or at
    // the first entry whose target isn't the start of an instruction in this function.
    private List<Address> tableTargets(Function f, Address jmp, Address table) {
        List<Address> targets = new ArrayList<>();
        Sweep s = sweep(f, jmp);
        if (s == null) return targets;
        Address end = s.tables.higher(table);
        for (int k = 0; k < 256; k++) {
            try {
                Address at = table.add(4L * k);
                if ((end != null && at.compareTo(end) >= 0) || (k > 0 && currentProgram.getReferenceManager().hasReferencesTo(at))) break;
                Address t = table.add(currentProgram.getMemory().getInt(at));
                if (!s.starts.contains(t)) break;
                targets.add(t);
            } catch (Exception e) {
                break;
            }
        }
        return targets;
    }

    /** What a linear pass over one function's bytes found: where instructions start, what `lea`s point at. */
    private static final class Sweep {
        final Set<Address> starts = new HashSet<>();
        final TreeSet<Address> tables = new TreeSet<>();
    }

    /** Sweeps by the start of the stretch they cover, for this run. */
    private final Map<Address, Sweep> sweeps = new HashMap<>();

    // The code after an unguarded table is reached only through it, so the analysis never
    // disassembled it and nothing marks where the next table starts. Decode the function's whole
    // stretch in a row, in memory only: its `.pdata` entry on Windows, else up to the next function.
    private Sweep sweep(Function f, Address jmp) {
        Address[] range = pdataRange(jmp);
        if (range == null) {
            MemoryBlock block = currentProgram.getMemory().getBlock(f.getEntryPoint());
            if (block == null) return null;
            FunctionIterator next = currentProgram.getFunctionManager().getFunctions(f.getEntryPoint().next(), true);
            Address hi = next.hasNext() ? next.next().getEntryPoint() : block.getEnd();
            range = new Address[] {f.getEntryPoint(), hi};
        }
        Sweep s = sweeps.get(range[0]);
        if (s != null) return s;
        s = new Sweep();
        PseudoDisassembler decoder = new PseudoDisassembler(currentProgram);
        Address a = range[0];
        try {
            for (int n = 0; n < SWEEP_INSTRUCTIONS && a.compareTo(range[1]) < 0; n++) {
                PseudoInstruction i;
                try {
                    i = decoder.disassemble(a);
                } catch (Exception e) {
                    i = null;
                }
                if (i == null) {
                    a = a.add(1);
                    continue;
                }
                s.starts.add(a);
                Address t = "LEA".equals(i.getMnemonicString()) ? leaTarget(i) : null;
                if (t != null) s.tables.add(t);
                a = a.add(i.getLength());
            }
        } catch (Exception e) {
            // Ran off the end of the address space: keep what was found.
        }
        sweeps.put(range[0], s);
        return s;
    }

    /** The instructions one sweep decodes at most (a function that big is very rare). */
    private static final int SWEEP_INSTRUCTIONS = 1 << 20;

    // The x64 exception table (`.pdata`: begin, end and unwind RVAs) holds every function's extent.
    private Address[] pdataRange(Address at) {
        MemoryBlock pdata = currentProgram.getMemory().getBlock(".pdata");
        if (pdata == null || !pdata.isInitialized()) return null;
        Address base = currentProgram.getImageBase();
        try {
            for (long off = 0; off + 12 <= pdata.getSize(); off += 12) {
                Address begin = base.add(Integer.toUnsignedLong(currentProgram.getMemory().getInt(pdata.getStart().add(off))));
                Address end = base.add(Integer.toUnsignedLong(currentProgram.getMemory().getInt(pdata.getStart().add(off + 4))));
                if (begin.compareTo(at) <= 0 && at.compareTo(end) < 0) return new Address[] {begin, end};
            }
        } catch (Exception e) {
            return null;
        }
        return null;
    }

    // Where a `lea` with a fixed address (`[rip + x]`) points.
    private Address leaTarget(Instruction i) {
        for (Reference r : i.getReferencesFrom()) {
            if (r.isMemoryReference() && !r.getReferenceType().isFlow()) return r.getToAddress();
        }
        Object[] op = i.getOpObjects(1);
        if (op.length != 1) return null;
        if (op[0] instanceof Address a) return a;
        if (op[0] instanceof Scalar s && i.toString().contains("[0x")) return toAddr(s.getUnsignedValue());
        return null;
    }

    private Function findByName(String name) {
        if (name == null || name.isEmpty()) return null;
        List<Function> fs = getGlobalFunctions(name);
        return fs.isEmpty() ? null : fs.get(0);
    }

    // ---- tiny JSON helpers (we control both ends; no external JSON library needed) ----

    private static void writeResult(BufferedWriter out, long id, String resultJson) throws Exception {
        out.write("{\"id\":" + id + ",\"ok\":true,\"result\":" + resultJson + "}\n");
        out.flush();
    }

    private static void writeError(BufferedWriter out, long id, String code, String message) throws Exception {
        out.write("{\"id\":" + id + ",\"ok\":false,\"error\":{\"code\":\"" + code + "\",\"message\":\"" + jsonEscape(message) + "\"}}\n");
        out.flush();
    }

    private static boolean tokensMatch(String a, String b) {
        if (a == null || b == null) return false;
        byte[] x = a.getBytes(StandardCharsets.UTF_8);
        byte[] y = b.getBytes(StandardCharsets.UTF_8);
        if (x.length != y.length) return false;
        int diff = 0;
        for (int i = 0; i < x.length; i++) diff |= (x[i] ^ y[i]);
        return diff == 0;
    }

    private static void writeEndpoint(String path, int port) throws Exception {
        String json = "{\"host\":\"127.0.0.1\",\"port\":" + port + "}";
        Path target = Paths.get(path);
        Path partial = Paths.get(path + ".part");
        Files.write(partial, json.getBytes(StandardCharsets.UTF_8));
        Files.move(partial, target, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }

    // Minimal, forgiving extractors for the flat request objects we send.
    private static String jsonString(String json, String key) {
        String needle = "\"" + key + "\"";
        int k = json.indexOf(needle);
        if (k < 0) return "";
        int colon = json.indexOf(':', k + needle.length());
        if (colon < 0) return "";
        int i = colon + 1;
        while (i < json.length() && Character.isWhitespace(json.charAt(i))) i++;
        if (i >= json.length() || json.charAt(i) != '"') return "";
        i++;
        StringBuilder sb = new StringBuilder();
        while (i < json.length()) {
            char c = json.charAt(i);
            if (c == '\\' && i + 1 < json.length()) {
                char n = json.charAt(i + 1);
                switch (n) {
                    case 'n': sb.append('\n'); break;
                    case 't': sb.append('\t'); break;
                    case 'r': sb.append('\r'); break;
                    default: sb.append(n); break;
                }
                i += 2;
                continue;
            }
            if (c == '"') break;
            sb.append(c);
            i++;
        }
        return sb.toString();
    }

    private static long jsonLong(String json, String key, long dflt) {
        String needle = "\"" + key + "\"";
        int k = json.indexOf(needle);
        if (k < 0) return dflt;
        int colon = json.indexOf(':', k + needle.length());
        if (colon < 0) return dflt;
        int i = colon + 1;
        while (i < json.length() && Character.isWhitespace(json.charAt(i))) i++;
        int start = i;
        while (i < json.length() && (Character.isDigit(json.charAt(i)) || json.charAt(i) == '-')) i++;
        try {
            return Long.parseLong(json.substring(start, i));
        } catch (Exception e) {
            return dflt;
        }
    }

    private static String jsonEscape(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }
}
