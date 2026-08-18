import os
import json
import tempfile
import logging
from typing import Optional

_logger = logging.getLogger(__name__)

try:
    import pyghidra
    _HAS_PYGHIDRA = True
except ImportError:
    _HAS_PYGHIDRA = False
    _logger.warning("pyghidra not installed. Ghidra analysis unavailable.")

_GHIDRA_STARTED = False


def _ensure_ghidra(install_dir: str) -> None:
    global _GHIDRA_STARTED
    if _GHIDRA_STARTED:
        return
    if not _HAS_PYGHIDRA:
        raise RuntimeError("pyghidra is not installed. Install with: pip install pyghidra")
    if not os.path.exists(install_dir):
        raise FileNotFoundError(f"Ghidra install directory not found: {install_dir}")
    pyghidra.start(install_dir=install_dir)
    _GHIDRA_STARTED = True


def _get_program(flat):
    """Get the underlying Ghidra Program from a FlatProgramAPI instance."""
    return flat.currentProgram


class GhidraHeadlessService:
    def __init__(self, install_dir: str):
        self.install_dir = install_dir
        if _HAS_PYGHIDRA:
            try:
                _ensure_ghidra(install_dir)
            except Exception as e:
                _logger.warning("Ghidra init failed: %s", e)
        else:
            _logger.warning("GhidraHeadlessService initialized without pyghidra")

    def _open_binary(self, binary_path: str):
        """Context manager that opens a binary in Ghidra with a writable temp project."""
        tmpdir = tempfile.mkdtemp(prefix="hexstrike_ghidra_")
        return pyghidra.open_program(binary_path, project_location=tmpdir)

    def analyze_binary(self, binary_path: str) -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                result = self._collect_full_analysis(flat, prog, binary_path)
                return json.dumps(result, indent=2)
        except Exception as e:
            return json.dumps({"error": f"Ghidra analysis failed: {str(e)}"})

    def decompile_function(self, binary_path: str, function_name: str) -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                return self._decompile_function(prog, function_name)
        except Exception as e:
            return json.dumps({"error": f"Decompilation failed: {str(e)}"})

    def list_functions(self, binary_path: str) -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                functions = self._list_functions(prog)
                return json.dumps(functions, indent=2)
        except Exception as e:
            return json.dumps({"error": str(e)})

    def list_strings(self, binary_path: str) -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                strings = self._list_strings(prog)
                return json.dumps(strings, indent=2)
        except Exception as e:
            return json.dumps({"error": str(e)})

    def list_segments(self, binary_path: str) -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                segments = self._list_segments(prog)
                return json.dumps(segments, indent=2)
        except Exception as e:
            return json.dumps({"error": str(e)})

    def list_imports(self, binary_path: str) -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                imports = self._list_imports(prog)
                return json.dumps(imports, indent=2)
        except Exception as e:
            return json.dumps({"error": str(e)})

    def list_exports(self, binary_path: str) -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                exports = self._list_exports(prog)
                return json.dumps(exports, indent=2)
        except Exception as e:
            return json.dumps({"error": str(e)})

    # ── Phase 4: Ghidra RE Depth ──────────────────────────────────

    def get_xrefs(self, binary_path: str, address: str) -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                result = self._get_xrefs(prog, address)
                return json.dumps(result, indent=2)
        except Exception as e:
            return json.dumps({"error": f"Xrefs failed: {str(e)}"})

    def rename_function(self, binary_path: str, old_name: str, new_name: str) -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                result = self._rename_function(prog, old_name, new_name)
                return json.dumps(result, indent=2)
        except Exception as e:
            return json.dumps({"error": f"Rename failed: {str(e)}"})

    def set_comment(self, binary_path: str, address: str, comment: str, comment_type: str = "plate") -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                result = self._set_comment(prog, address, comment, comment_type)
                return json.dumps(result, indent=2)
        except Exception as e:
            return json.dumps({"error": f"Set comment failed: {str(e)}"})

    def rename_variable(self, binary_path: str, function_name: str, old_name: str, new_name: str) -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                result = self._rename_variable(prog, function_name, old_name, new_name)
                return json.dumps(result, indent=2)
        except Exception as e:
            return json.dumps({"error": f"Variable rename failed: {str(e)}"})

    def set_variable_type(self, binary_path: str, function_name: str, var_name: str, type_str: str) -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                result = self._set_variable_type(prog, function_name, var_name, type_str)
                return json.dumps(result, indent=2)
        except Exception as e:
            return json.dumps({"error": f"Variable type set failed: {str(e)}"})

    def set_function_prototype(self, binary_path: str, function_name: str, return_type: str, params_json: str = "[]") -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            params = json.loads(params_json) if isinstance(params_json, str) else params_json
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                result = self._set_function_prototype(prog, function_name, return_type, params)
                return json.dumps(result, indent=2)
        except Exception as e:
            return json.dumps({"error": f"Set prototype failed: {str(e)}"})

    def search_functions(self, binary_path: str, pattern: str) -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                result = self._search_functions(prog, pattern)
                return json.dumps(result, indent=2)
        except Exception as e:
            return json.dumps({"error": f"Search failed: {str(e)}"})

    def disassemble_function(self, binary_path: str, function_name: str) -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                result = self._disassemble_function(prog, function_name)
                return json.dumps(result, indent=2)
        except Exception as e:
            return json.dumps({"error": f"Disassembly failed: {str(e)}"})

    def list_classes(self, binary_path: str) -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                result = self._list_classes(prog)
                return json.dumps(result, indent=2)
        except Exception as e:
            return json.dumps({"error": f"List classes failed: {str(e)}"})

    def list_data_items(self, binary_path: str) -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                result = self._list_data_items(prog)
                return json.dumps(result, indent=2)
        except Exception as e:
            return json.dumps({"error": f"List data items failed: {str(e)}"})

    def rename_data(self, binary_path: str, address: str, new_name: str) -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                result = self._rename_data(prog, address, new_name)
                return json.dumps(result, indent=2)
        except Exception as e:
            return json.dumps({"error": f"Rename data failed: {str(e)}"})

    def decompile_by_address(self, binary_path: str, address: str) -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                result = self._decompile_by_address(prog, address)
                return json.dumps(result, indent=2)
        except Exception as e:
            return json.dumps({"error": f"Decompile by address failed: {str(e)}"})

    def get_function_by_address(self, binary_path: str, address: str) -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                result = self._get_function_by_address(prog, address)
                return json.dumps(result, indent=2)
        except Exception as e:
            return json.dumps({"error": f"Get function by address failed: {str(e)}"})

    def list_strings_filtered(self, binary_path: str, filter_str: str = "") -> str:
        if not os.path.exists(binary_path):
            return json.dumps({"error": f"Binary not found at {binary_path}"})
        if not _HAS_PYGHIDRA:
            return json.dumps({"error": "pyghidra not installed"})
        try:
            with self._open_binary(binary_path) as flat:
                prog = _get_program(flat)
                result = self._list_strings_filtered(prog, filter_str)
                return json.dumps(result, indent=2)
        except Exception as e:
            return json.dumps({"error": f"List strings filtered failed: {str(e)}"})

    # ── Private implementation helpers ──

    @staticmethod
    def _collect_full_analysis(flat, prog, binary_path: str) -> dict:
        return {
            "binary": os.path.basename(binary_path),
            "functions": GhidraHeadlessService._list_functions(prog),
            "strings": GhidraHeadlessService._list_strings(prog)[:200],
            "segments": GhidraHeadlessService._list_segments(prog),
            "imports": GhidraHeadlessService._list_imports(prog)[:100],
            "exports": GhidraHeadlessService._list_exports(prog)[:100],
        }

    @staticmethod
    def _list_functions(prog) -> list:
        fm = prog.getFunctionManager()
        functions = []
        for func in fm.getFunctions(True):
            functions.append({
                "name": func.getName(),
                "address": str(func.getEntryPoint()),
                "body_start": str(func.getBody().getMinAddress()),
                "body_end": str(func.getBody().getMaxAddress()),
            })
        return functions

    @staticmethod
    def _decompile_function(prog, function_name: str) -> str:
        from ghidra.app.decompiler import DecompInterface
        from ghidra.util.task import ConsoleTaskMonitor
        fm = prog.getFunctionManager()
        decomp = DecompInterface()
        decomp.openProgram(prog)
        for func in fm.getFunctions(True):
            if func.getName() == function_name:
                results = decomp.decompileFunction(func, 30, ConsoleTaskMonitor())
                if results and results.decompileCompleted():
                    return results.getDecompiledFunction().getC()
                return json.dumps({"error": "Decompilation failed"})
        return json.dumps({"error": f"Function '{function_name}' not found"})

    @staticmethod
    def _list_strings(prog) -> list:
        listing = prog.getListing()
        strings = []
        seen = set()
        for data in listing.getDefinedData(True):
            try:
                if data.isString():
                    addr = str(data.getAddress())
                    val = str(data.getValue())
                    if val not in seen:
                        seen.add(val)
                        strings.append({"address": addr, "value": val[:500]})
            except Exception:
                pass
        return strings

    @staticmethod
    def _list_segments(prog) -> list:
        memory = prog.getMemory()
        segments = []
        for block in memory.getBlocks():
            segments.append({
                "name": block.getName(),
                "start": str(block.getStart()),
                "end": str(block.getEnd()),
                "size": str(block.getSize()),
                "permissions": "".join([
                    "r" if block.isRead() else "",
                    "w" if block.isWrite() else "",
                    "x" if block.isExecute() else "",
                ]),
            })
        return segments

    @staticmethod
    def _list_imports(prog) -> list:
        sym_table = prog.getSymbolTable()
        imports = []
        for sym in sym_table.getExternalSymbols():
            imports.append({
                "name": sym.getName(),
                "address": str(sym.getAddress()),
            })
        return imports

    @staticmethod
    def _list_exports(prog) -> list:
        sym_table = prog.getSymbolTable()
        exports = []
        for sym in sym_table.getAllSymbols(True):
            try:
                if sym.isExternalEntryPoint():
                    exports.append({
                        "name": sym.getName(),
                        "address": str(sym.getAddress()),
                    })
            except Exception:
                pass
        return exports

    @staticmethod
    def _get_xrefs(prog, address: str) -> dict:
        from ghidra.program.model.symbol import RefType
        addr = prog.getAddressFactory().getAddress(address)
        if addr is None:
            return {"error": f"Invalid address: {address}"}
        ref_mgr = prog.getReferenceManager()
        refs_to = []
        for ref in ref_mgr.getReferencesTo(addr):
            refs_to.append({
                "from_address": str(ref.getFromAddress()),
                "to_address": str(ref.getToAddress()),
                "reference_type": str(ref.getReferenceType().getName()),
                "is_primary": ref.isPrimary(),
            })
        refs_from = []
        for ref in ref_mgr.getReferencesFrom(addr):
            refs_from.append({
                "from_address": str(ref.getFromAddress()),
                "to_address": str(ref.getToAddress()),
                "reference_type": str(ref.getReferenceType().getName()),
                "is_primary": ref.isPrimary(),
            })
        return {
            "address": address,
            "references_to": refs_to,
            "references_from": refs_from,
        }

    @staticmethod
    def _rename_function(prog, old_name: str, new_name: str) -> dict:
        from ghidra.program.model.symbol import SourceType
        fm = prog.getFunctionManager()
        for func in fm.getFunctions(True):
            if func.getName() == old_name:
                tx_id = prog.startTransaction("rename function")
                try:
                    func.setName(new_name, SourceType.USER_DEFINED)
                    prog.endTransaction(tx_id, True)
                except Exception as e:
                    prog.endTransaction(tx_id, False)
                    return {"error": f"Rename transaction failed: {str(e)}"}
                return {
                    "success": True,
                    "old_name": old_name,
                    "new_name": new_name,
                    "address": str(func.getEntryPoint()),
                }
        return {"error": f"Function '{old_name}' not found"}

    @staticmethod
    def _set_comment(prog, address: str, comment: str, comment_type: str) -> dict:
        from ghidra.program.model.listing import CodeUnit
        addr = prog.getAddressFactory().getAddress(address)
        if addr is None:
            return {"error": f"Invalid address: {address}"}
        listing = prog.getListing()
        cu = listing.getCodeUnitAt(addr)
        if cu is None:
            return {"error": f"No code unit at address: {address}"}
        type_map = {
            "plate": CodeUnit.PLATE_COMMENT,
            "pre": CodeUnit.PRE_COMMENT,
            "post": CodeUnit.POST_COMMENT,
            "eol": CodeUnit.EOL_COMMENT,
            "repeatable": CodeUnit.REPEATABLE_COMMENT,
        }
        ct = type_map.get(comment_type.lower())
        if ct is None:
            return {"error": f"Invalid comment type: {comment_type}. Choose: plate, pre, post, eol, repeatable"}
        tx_id = prog.startTransaction("set comment")
        try:
            cu.setComment(ct, comment)
            prog.endTransaction(tx_id, True)
        except Exception as e:
            prog.endTransaction(tx_id, False)
            return {"error": f"Set comment transaction failed: {str(e)}"}
        return {
            "success": True,
            "address": address,
            "comment_type": comment_type,
            "comment": comment,
        }

    @staticmethod
    def _rename_variable(prog, function_name: str, old_name: str, new_name: str) -> dict:
        from ghidra.program.model.symbol import SourceType
        from ghidra.program.model.listing import Parameter
        fm = prog.getFunctionManager()
        for func in fm.getFunctions(True):
            if func.getName() == function_name:
                tx_id = prog.startTransaction("rename variable")
                try:
                    for var in func.getLocalVariables():
                        if var.getName() == old_name:
                            var.setName(new_name, SourceType.USER_DEFINED)
                            prog.endTransaction(tx_id, True)
                            return {
                                "success": True,
                                "function": function_name,
                                "old_name": old_name,
                                "new_name": new_name,
                                "variable_type": "local",
                            }
                    for param in func.getParameters():
                        if param.getName() == old_name:
                            param.setName(new_name, SourceType.USER_DEFINED)
                            prog.endTransaction(tx_id, True)
                            return {
                                "success": True,
                                "function": function_name,
                                "old_name": old_name,
                                "new_name": new_name,
                                "variable_type": "parameter",
                            }
                    prog.endTransaction(tx_id, False)
                except Exception as e:
                    prog.endTransaction(tx_id, False)
                    return {"error": f"Variable rename transaction failed: {str(e)}"}
                return {"error": f"Variable '{old_name}' not found in function '{function_name}'"}
        return {"error": f"Function '{function_name}' not found"}

    @staticmethod
    def _set_variable_type(prog, function_name: str, var_name: str, type_str: str) -> dict:
        dtm = prog.getDataTypeManager()
        data_type = dtm.getDataType("/" + type_str.replace(".", "/"))
        if data_type is None:
            for dt in dtm.getAllDataTypes():
                if dt.getName() == type_str:
                    data_type = dt
                    break
        if data_type is None:
            return {"error": f"Data type '{type_str}' not found in program"}
        fm = prog.getFunctionManager()
        for func in fm.getFunctions(True):
            if func.getName() == function_name:
                tx_id = prog.startTransaction("set variable type")
                try:
                    for var in func.getLocalVariables():
                        if var.getName() == var_name:
                            var.setDataType(data_type)
                            prog.endTransaction(tx_id, True)
                            return {
                                "success": True,
                                "function": function_name,
                                "variable": var_name,
                                "new_type": type_str,
                            }
                    for param in func.getParameters():
                        if param.getName() == var_name:
                            param.setDataType(data_type)
                            prog.endTransaction(tx_id, True)
                            return {
                                "success": True,
                                "function": function_name,
                                "variable": var_name,
                                "new_type": type_str,
                            }
                    prog.endTransaction(tx_id, False)
                except Exception as e:
                    prog.endTransaction(tx_id, False)
                    return {"error": f"Set type transaction failed: {str(e)}"}
                return {"error": f"Variable '{var_name}' not found in function '{function_name}'"}
        return {"error": f"Function '{function_name}' not found"}

    @staticmethod
    def _set_function_prototype(prog, function_name: str, return_type: str, params: list) -> dict:
        dtm = prog.getDataTypeManager()
        ret_dt = dtm.getDataType("/" + return_type.replace(".", "/"))
        if ret_dt is None:
            for dt in dtm.getAllDataTypes():
                if dt.getName() == return_type:
                    ret_dt = dt
                    break
            if ret_dt is None and return_type.lower() in ("void", ""):
                from ghidra.program.model.data import VoidDataType
                ret_dt = VoidDataType()
        if ret_dt is None:
            return {"error": f"Return type '{return_type}' not found"}
        fm = prog.getFunctionManager()
        for func in fm.getFunctions(True):
            if func.getName() == function_name:
                tx_id = prog.startTransaction("set function prototype")
                try:
                    func.setReturnType(ret_dt, ghidra.program.model.symbol.SourceType.USER_DEFINED)  # noqa: F821
                    func.setCustomVariableStorage(True)
                    from ghidra.program.model.listing import ParameterImpl
                    existing_params = list(func.getParameters())
                    for p in existing_params:
                        func.removeParameter(p.getOrdinal())
                    for i, pdef in enumerate(params):
                        pname = pdef.get("name", f"param{i}")
                        ptype_str = pdef.get("type", "int")
                        pdt = dtm.getDataType("/" + ptype_str.replace(".", "/"))
                        if pdt is None:
                            for dt in dtm.getAllDataTypes():
                                if dt.getName() == ptype_str:
                                    pdt = dt
                                    break
                        if pdt is None:
                            from ghidra.program.model.data import IntegerDataType
                            pdt = IntegerDataType()
                        new_param = ParameterImpl(pname, pdt, func)
                        func.insertParameter(i, new_param)
                    prog.endTransaction(tx_id, True)
                except Exception as e:
                    prog.endTransaction(tx_id, False)
                    return {"error": f"Set prototype transaction failed: {str(e)}"}
                return {
                    "success": True,
                    "function": function_name,
                    "return_type": return_type,
                    "parameters": params,
                }
        return {"error": f"Function '{function_name}' not found"}

    @staticmethod
    def _search_functions(prog, pattern: str) -> list:
        fm = prog.getFunctionManager()
        results = []
        pattern_lower = pattern.lower()
        for func in fm.getFunctions(True):
            name = func.getName()
            if pattern_lower in name.lower():
                results.append({
                    "name": name,
                    "address": str(func.getEntryPoint()),
                    "body_start": str(func.getBody().getMinAddress()),
                    "body_end": str(func.getBody().getMaxAddress()),
                })
        return results

    @staticmethod
    def _disassemble_function(prog, function_name: str) -> list:
        from ghidra.app.plugin.processors.sleigh.symbol import OperandSymbol
        listing = prog.getListing()
        fm = prog.getFunctionManager()
        instructions = []
        for func in fm.getFunctions(True):
            if func.getName() == function_name:
                addr = func.getEntryPoint()
                instr = listing.getInstructionAt(addr)
                while instr is not None and func.getBody().contains(instr.getAddress()):
                    mnemonic = instr.getMnemonicString()
                    op_str = instr.toString()
                    instructions.append({
                        "address": str(instr.getAddress()),
                        "mnemonic": mnemonic,
                        "operands": op_str.replace(mnemonic, "", 1).strip(),
                        "bytes": " ".join(f"{b:02x}" for b in instr.getBytes()),
                        "length": instr.getLength(),
                    })
                    instr = instr.getNext()
                    if instr is None:
                        break
                return instructions
        return [{"error": f"Function '{function_name}' not found"}]

    @staticmethod
    def _list_classes(prog) -> list:
        sym_table = prog.getSymbolTable()
        classes = {}
        for sym in sym_table.getAllSymbols(True):
            try:
                ns = sym.getParentNamespace()
                if ns and not ns.isGlobal():
                    ns_name = ns.getName()
                    if ns_name not in classes:
                        classes[ns_name] = {"name": ns_name, "methods": [], "symbol_count": 0}
                    classes[ns_name]["symbol_count"] += 1
                    if sym.getSymbolType().toString() == "Function":
                        classes[ns_name]["methods"].append(sym.getName())
            except Exception:
                pass
        return sorted(classes.values(), key=lambda x: x["name"])

    @staticmethod
    def _list_data_items(prog) -> list:
        listing = prog.getListing()
        items = []
        seen = set()
        for data in listing.getDefinedData(True):
            try:
                if data.isString():
                    continue
                addr = str(data.getAddress())
                val = str(data.getValue())
                if addr not in seen:
                    seen.add(addr)
                    items.append({
                        "address": addr,
                        "name": data.getLabel(),
                        "value": str(val)[:200],
                        "type": str(data.getDataType().getName()),
                        "size": data.getLength(),
                    })
            except Exception:
                pass
        return items

    @staticmethod
    def _rename_data(prog, address: str, new_name: str) -> dict:
        from ghidra.program.model.symbol import SourceType
        addr = prog.getAddressFactory().getAddress(address)
        if addr is None:
            return {"error": f"Invalid address: {address}"}
        sym_table = prog.getSymbolTable()
        symbols = list(sym_table.getSymbols(addr))
        if not symbols:
            return {"error": f"No symbol at address: {address}"}
        tx_id = prog.startTransaction("rename data")
        try:
            for sym in symbols:
                sym.setName(new_name, SourceType.USER_DEFINED)
            prog.endTransaction(tx_id, True)
        except Exception as e:
            prog.endTransaction(tx_id, False)
            return {"error": f"Rename data transaction failed: {str(e)}"}
        return {"success": True, "address": address, "new_name": new_name}

    @staticmethod
    def _decompile_by_address(prog, address: str) -> str:
        from ghidra.app.decompiler import DecompInterface
        from ghidra.util.task import ConsoleTaskMonitor
        addr_obj = prog.getAddressFactory().getAddress(address)
        if addr_obj is None:
            return json.dumps({"error": f"Invalid address: {address}"})
        fm = prog.getFunctionManager()
        func = fm.getFunctionContaining(addr_obj)
        if func is None:
            return json.dumps({"error": f"No function found at address: {address}"})
        decomp = DecompInterface()
        decomp.openProgram(prog)
        results = decomp.decompileFunction(func, 30, ConsoleTaskMonitor())
        if results and results.decompileCompleted():
            return json.dumps({
                "function": func.getName(),
                "address": str(func.getEntryPoint()),
                "decompiled": results.getDecompiledFunction().getC(),
            }, indent=2)
        return json.dumps({"error": "Decompilation failed"})

    @staticmethod
    def _get_function_by_address(prog, address: str) -> dict:
        addr_obj = prog.getAddressFactory().getAddress(address)
        if addr_obj is None:
            return {"error": f"Invalid address: {address}"}
        fm = prog.getFunctionManager()
        func = fm.getFunctionContaining(addr_obj)
        if func is None:
            return {"error": f"No function found at address: {address}"}
        return {
            "name": func.getName(),
            "address": str(func.getEntryPoint()),
            "body_start": str(func.getBody().getMinAddress()),
            "body_end": str(func.getBody().getMaxAddress()),
            "signature": func.getPrototypeString(),
        }

    @staticmethod
    def _list_strings_filtered(prog, filter_str: str) -> list:
        all_strings = GhidraHeadlessService._list_strings(prog)
        if not filter_str:
            return all_strings
        flt = filter_str.lower()
        return [s for s in all_strings if flt in s["value"].lower() or flt in s["address"].lower()]
