"""Read the IDA prototype for a captured function entry."""

from collections.abc import Sequence
from dataclasses import dataclass

import ida_funcs
import ida_ida
import ida_nalt
import ida_typeinf

from .angr_backend import MAX_ARGS
from .case import Case
from .engine import ARCHITECTURES
from .parameters import MAX_BUFFERS, ParameterTemplate


DECOMPILER_TIMEOUT_MS = 2000


@dataclass(frozen=True)
class Parameter:
    name: str
    type_name: str
    bits: int
    signed: bool
    is_pointer: bool


@dataclass(frozen=True)
class FunctionSignature:
    status: str
    note: str
    parameters: tuple[Parameter, ...] = ()
    allow_positional: bool = False


def encode_integer_argument(value: int, parameter: Parameter, word_bits: int) -> int:
    """Normalize a scalar into the ABI machine word, preserving its bit pattern."""
    word_limit = 1 << word_bits
    lower = -(1 << (parameter.bits - 1)) if parameter.signed else 0
    if parameter.signed and word_limit + lower <= value < word_limit:
        value -= word_limit
    if not lower <= value < (1 << parameter.bits):
        raise ValueError(f"参数 {parameter.name} 的值超出了 {parameter.bits} 位类型能表达的位模式。")
    if parameter.signed and value >= -lower:
        value -= 1 << parameter.bits
    return value % word_limit


def bind_template_signature(case: Case, template: ParameterTemplate, signature: FunctionSignature | None = None
                            ) -> tuple[FunctionSignature, tuple[int | None, ...]]:
    """Share entry and slot validation between IDA and its MCP adapter."""
    template.check_target(case)
    if signature is None:
        signature = detect_signature(case)
        if signature.allow_positional and signature.status == "manual" and template.args:
            signature = decompile_signature(case)
    if not signature.allow_positional:
        raise ValueError(signature.note)
    if len(signature.parameters) != len(template.args):
        raise ValueError(f"模板有 {len(template.args)} 个参数，当前签名有 {len(signature.parameters)} 个。"
                         "请核对或调整参数类型。")
    values = []
    for index, (value, parameter) in enumerate(zip(template.args, signature.parameters), 1):
        if parameter.is_pointer:
            if value not in (None, 0):
                raise ValueError(f"参数 {index} 是指针。模板可保存本地缓冲区或空指针；固定地址可用运行配置。")
            values.append(value)
        elif value is None:
            raise ValueError(f"参数 {index} 是整数，模板中的对应项是指针缓冲区。")
        else:
            values.append(encode_integer_argument(value, parameter, ARCHITECTURES[case.arch].bits))
    return signature, tuple(values)


def _scalar(type_info, word_bytes):
    size = type_info.get_size()
    if type_info.is_ptr():
        return size == word_bytes
    return type_info.is_integral() and size in (1, 2, 4, 8) and size <= word_bytes


def supported_stack_arguments(case: Case, parameters: Sequence[Parameter]) -> bool:
    return not (case.arch == "arm64" and ida_ida.inf_get_filetype() == ida_ida.f_MACHO
                and any(parameter.bits < 64 for parameter in parameters[8:]))


def detect_signature(case: Case) -> FunctionSignature:
    """Read a fixed scalar prototype when the selected PC starts a function."""
    if case.debugger_stack is not None:
        return FunctionSignature("manual", "调试停点使用捕获时的寄存器和栈。")
    func = ida_funcs.get_func(case.start)
    if func is None or func.start_ea != case.start:
        return FunctionSignature("manual", "起点在函数入口之外，可手动设置初始寄存器和内存。")

    prototype = ida_typeinf.tinfo_t()
    if ida_nalt.get_tinfo(prototype, case.start):
        guessed = (not ida_nalt.is_userti(case.start) and
                   (ida_nalt.is_type_guessed_by_ida(case.start) or ida_nalt.is_type_guessed_by_hexrays(case.start)))
    elif ida_typeinf.guess_tinfo(prototype, case.start) == ida_typeinf.GUESS_FUNC_OK:
        guessed = True
    else:
        return FunctionSignature("manual", "IDA 尚无可用的函数签名，可按当前调用约定手填机器字参数。",
                                 allow_positional=True)

    return _from_prototype(case, prototype, guessed=guessed)


def trial_signature(case: Case) -> FunctionSignature:
    """Prefer recorded types, then try Hex-Rays even for IDA's guessed void()."""
    if case.is_selection or case.debugger_stack is not None:
        return FunctionSignature("manual", "试运行需要完整函数，请选择函数入口。")
    signature = detect_signature(case)
    if signature.status != "stored" and signature.allow_positional:
        try:
            inferred = decompile_signature(case, trial=True)
        except (ImportError, RuntimeError, ValueError) as error:
            if not signature.parameters:
                return FunctionSignature("manual", f"未能确认参数。{error}", allow_positional=True)
        else:
            if inferred.status != "manual" or not inferred.allow_positional or not signature.parameters:
                signature = inferred
    if sum(p.is_pointer for p in signature.parameters) > MAX_BUFFERS:
        return FunctionSignature("manual", f"试运行最多分配 {MAX_BUFFERS} 个缓冲区，请手动设置参数。",
                                 allow_positional=True)
    return signature


def _trial_pointers(case, signature, cfunc):
    """Identify simple *(T *)(arg + local) uses in a guessed prototype only."""
    import ida_hexrays as h

    arguments = {idx: position for position, idx in enumerate(cfunc.argidx)}
    parameters = list(signature.parameters)
    if len(arguments) != len(parameters):
        return signature
    inferred = set()

    class Dereferences(h.ctree_visitor_t):
        def visit_expr(self, expr):
            if expr.op != h.cot_ptr or expr.x.op != h.cot_cast:
                return 0
            address = expr.x.x
            if address.op == h.cot_add:
                # Two arguments in the same address leave the base ambiguous.
                offset = address.y
                if offset.op in (h.cot_postinc, h.cot_postdec):
                    offset = offset.x
                if offset.op != h.cot_num and (offset.op != h.cot_var or offset.v.idx in arguments):
                    return 0
                address = address.x
            if address.op != h.cot_var or address.v.idx not in arguments:
                return 0
            index = arguments[address.v.idx]
            item = parameters[index]
            if not item.is_pointer and item.bits == ARCHITECTURES[case.arch].bits:
                parameters[index] = Parameter(item.name, str(expr.x.type), item.bits, False, True)
                inferred.add(index + 1)
            return 0

    Dereferences(h.CV_FAST).apply_to(cfunc.body, None)
    note = "参数由 Hex-Rays 推测，请核对参数类型。"
    if inferred:
        indices = "、".join(map(str, sorted(inferred)))
        note = f"根据 Hex-Rays 解引用推测参数 {indices} 为指针，请核对。"
    return FunctionSignature("guessed", note, tuple(parameters), True)


def decompile_signature(case: Case, *, trial=False) -> FunctionSignature:
    """Ask the decompiler for a candidate type for the captured entry."""
    import ida_hexrays

    func = ida_funcs.get_func(case.start)
    if func is None or func.start_ea != case.start:
        raise ValueError("此起点不在 IDA 函数入口。")
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("当前架构的 Hex-Rays 反编译器不可用。")
    previous = ida_hexrays.get_decompiler_timeout()
    ida_hexrays.set_decompiler_timeout(min(previous or DECOMPILER_TIMEOUT_MS, DECOMPILER_TIMEOUT_MS))
    failure = ida_hexrays.hexrays_failure_t()
    try:
        result = ida_hexrays.decompile_function(
            case.start, failure, ida_hexrays.DECOMP_NO_WAIT | ida_hexrays.DECOMP_GXREFS_NOUPD,
        )
        prototype = ida_typeinf.tinfo_t()
        if not result or not result.get_func_type(prototype):
            if failure.code == ida_hexrays.MERR_TIMEOUT:
                raise RuntimeError("反编译识别超时。可按调用约定手填参数。")
            raise RuntimeError("Hex-Rays 未得到可用的签名。可按调用约定手填参数。")
        signature = _from_prototype(case, prototype, guessed=True)
        if trial and signature.status == "guessed":
            return _trial_pointers(case, signature, result)
        return signature
    finally:
        ida_hexrays.set_decompiler_timeout(previous)


def _from_prototype(case, prototype, *, guessed):
    details = ida_typeinf.func_type_data_t()
    if not prototype.get_func_details(details, ida_typeinf.GTD_NO_ARGLOCS):
        return FunctionSignature("manual", "IDA 已记录的类型无法读取为函数签名，可手动设置寄存器和内存。")
    if details.is_vararg_cc():
        return FunctionSignature("manual", "此函数的签名包含可变参数，可手动设置寄存器和内存。")

    supported_cc = (ida_typeinf.CM_CC_CDECL, ida_typeinf.CM_CC_VOIDARG)
    if case.arch == "x86_64":
        supported_cc += (ida_typeinf.CM_CC_FASTCALL,)
    if (details.get_cc() not in supported_cc or details.flags & ida_typeinf.FTI_EXPLOCS or
            details.get_call_method() in (ida_typeinf.FTI_FARCALL, ida_typeinf.FTI_INTCALL)):
        return FunctionSignature("manual", "签名使用当前自动布置不支持的调用约定，可手动设置寄存器和内存。")
    word_bytes = 4 if case.arch == "x86" else 8
    if not details.rettype.is_void() and not _scalar(details.rettype, word_bytes):
        return FunctionSignature("manual", "签名的返回类型需要单独处理，可手动设置寄存器和内存。")
    if not len(details) and details.get_explicit_cc() != ida_typeinf.CM_CC_VOIDARG:
        return FunctionSignature("manual", "IDA 的签名未列出参数，可直接运行或按当前调用约定手填机器字参数。",
                                 allow_positional=True)
    if len(details) > MAX_ARGS:
        return FunctionSignature("manual", f"参数超过自动布置支持的 {MAX_ARGS} 项，可手动设置寄存器和内存。")

    parameters = []
    hidden = ida_typeinf.FAI_HIDDEN | ida_typeinf.FAI_RETPTR | ida_typeinf.FAI_STRUCT | ida_typeinf.FAI_SWIFTSELF
    for index, arg in enumerate(details, 1):
        name = arg.name or f"参数 {index}"
        if arg.flags & hidden or not _scalar(arg.type, word_bytes):
            return FunctionSignature("manual", f"签名中的「{name}」超出自动布置支持的标量范围，可手动设置寄存器和内存。")
        size = arg.type.get_size()
        pointer = arg.type.is_ptr()
        parameters.append(Parameter(name, arg.type.dstr(), size * 8, not pointer and arg.type.is_signed(), pointer))
    if not supported_stack_arguments(case, parameters):
        return FunctionSignature("manual", "此签名使用当前未覆盖的 Apple ARM64 窄整数栈布局，可手动设置寄存器和内存。")

    note = "参数来自 IDA 推测的签名，请核对后填写。" if guessed else "参数来自 IDA 记录的函数签名。"
    return FunctionSignature("guessed" if guessed else "stored", note, tuple(parameters), allow_positional=True)
