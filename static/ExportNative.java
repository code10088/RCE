// Export selected local IL2CPP functions without modifying the APK.
// @category IL2CPP
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOpAST;
import java.util.Iterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.data.IntegerDataType;
import java.util.ArrayList;
import java.util.HexFormat;
import ghidra.program.model.symbol.SourceType;
import com.google.gson.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;

public class ExportNative extends GhidraScript {
    private Address mapped(JsonObject item) throws Exception {
        if (!item.has("FileOffset")) {
            return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(item.get("Address").getAsLong());
        }
        byte[] expected = HexFormat.of().parseHex(item.get("EntryBytes").getAsString());
        Address found = null;
        for (Address candidate : currentProgram.getMemory().locateAddressesForFileOffset(item.get("FileOffset").getAsLong())) {
            byte[] bytes = new byte[expected.length];
            if (!currentProgram.getMemory().getBlock(candidate).isExecute()) continue;
            if (currentProgram.getMemory().getBytes(candidate, bytes) == bytes.length &&
                    java.util.Arrays.equals(bytes, expected)) {
                if (found != null) return null;
                found = candidate;
            }
        }
        return found;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Path selection = Paths.get(args[0]);
        Path output = Paths.get(args[1]);
        int timeout = Integer.parseInt(args[2]);
        JsonArray methods = JsonParser.parseString(Files.readString(selection, StandardCharsets.UTF_8)).getAsJsonArray();
        JsonArray index = new JsonArray();
        Path functions = output.resolve("functions");
        Files.createDirectories(functions);
        // Addresses from Il2CppDumper are ELF virtual addresses, not file offsets.
        for (JsonElement element : methods) {
            JsonObject item = element.getAsJsonObject();
            Address address = mapped(item);
            if (address == null) continue;
            if (!currentProgram.getMemory().contains(address)) continue;
            disassemble(address);
            Function function = getFunctionAt(address);
            if (function == null) function = createFunction(address, null);
            if (function != null) {
                String label = item.get("Name").getAsString().replaceAll("[^A-Za-z0-9_]", "_");
                function.setName(label + "_" + address.toString(), SourceType.USER_DEFINED);
                if (item.has("IntArity")) {
                    ArrayList<Variable> params = new ArrayList<>();
                    for (int i=0; i<item.get("IntArity").getAsInt(); i++)
                        params.add(new ParameterImpl("p"+i, IntegerDataType.dataType, currentProgram));
                    function.setReturnType(IntegerDataType.dataType, SourceType.USER_DEFINED);
                    function.replaceParameters(params, Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                                               true, SourceType.USER_DEFINED);
                }
            }
        }
        DecompInterface decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(currentProgram)) throw new IllegalStateException(decompiler.getLastMessage());
            for (JsonElement element : methods) {
                monitor.checkCancelled();
                JsonObject item = element.getAsJsonObject();
                JsonObject record = new JsonObject();
                record.addProperty("name", item.get("Name").getAsString());
                long value = item.get("Address").getAsLong();
                record.addProperty("address", "0x" + Long.toHexString(value));
                record.addProperty("metadata_signature", item.get("Signature").getAsString());
                Address address = mapped(item);
                if (address == null) {
                    record.addProperty("success", false);
                    record.addProperty("error", "Missing or ambiguous ELF byte mapping");
                    index.add(record);
                    continue;
                }
                record.addProperty("program_address", address.toString());
                record.addProperty("bytes_checked", item.has("FileOffset"));
                record.addProperty("int_prototype", item.has("IntArity"));
                long slide = address.getOffset() - value;
                Function function = getFunctionAt(address);
                if (function == null) {
                    record.addProperty("success", false);
                    record.addProperty("error", "No function created at mapped address");
                } else {
                    DecompileResults result = decompiler.decompileFunction(function, timeout, monitor);
                    boolean success = result.decompileCompleted() && result.getDecompiledFunction() != null;
                    record.addProperty("success", success);
                    if (success) {
                        String filename = "function_" + Long.toHexString(value) + ".c";
                        String text = "/* IL2CPP: " + item.get("Name").getAsString().replace("*/", "* /") +
                            "\nMetadata signature: " + item.get("Signature").getAsString().replace("*/", "* /") +
                            "\nPseudo-C; inferred types and locals require review. */\n\n" + result.getDecompiledFunction().getC();
                        Files.writeString(functions.resolve(filename), text, StandardCharsets.UTF_8);
                        record.addProperty("file", "functions/" + filename);
                        HighFunction high = result.getHighFunction();
                        if (high != null) {
                            JsonArray operations = new JsonArray();
                            Iterator<PcodeOpAST> ops = high.getPcodeOps();
                            while (ops.hasNext() && operations.size() < 65536) {
                                PcodeOpAST op = ops.next();
                                JsonObject node = new JsonObject();
                                node.addProperty("pc", "0x" + Long.toHexString(op.getSeqnum().getTarget().getOffset() - slide));
                                node.addProperty("opcode", op.getMnemonic());
                                if (op.getOutput() != null) {
                                    node.addProperty("result", op.getOutput().toString());
                                    node.addProperty("bytes", op.getOutput().getSize());
                                }
                                JsonArray inputs = new JsonArray();
                                for (int n = 0; n < op.getNumInputs(); n++)
                                    inputs.add(String.valueOf(op.getInput(n)));
                                node.add("inputs", inputs);
                                operations.add(node);
                            }
                            record.addProperty("truncated", ops.hasNext());
                            record.add("pcode", operations);
                        }
                    } else record.addProperty("error", result.getErrorMessage());
                }
                index.add(record);
                Files.writeString(output.resolve("index.json"), new GsonBuilder().setPrettyPrinting().create().toJson(index), StandardCharsets.UTF_8);
                println(record.get("name").getAsString() + ": " + record.get("success"));
            }
        } finally {
            decompiler.dispose();
        }
    }
}
