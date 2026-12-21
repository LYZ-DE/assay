#include <ida.hpp>
#include <bytes.hpp>
#include <idp.hpp>
#include <expr.hpp>
#include <kernwin.hpp>
#include <loader.hpp>
#include <windows.h>

#include "bootstrap_code.hpp"

static_assert(IDA_SDK_VERSION == 950, "Build this release with the IDA 9.5 SDK.");

namespace
{
constexpr size_t mount_only = 1;
constexpr char call_action[] = "assay:open-call";
constexpr char product_name[] = "Assay";
int module_anchor;

bool dll_path_hex(qstring &hex)
{
  HMODULE module = nullptr;
  if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                          | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                          reinterpret_cast<LPCWSTR>(&module_anchor), &module))
    return false;

  wchar_t path[32768];
  const DWORD length = GetModuleFileNameW(module, path, qnumber(path));
  if (length == 0 || length >= qnumber(path))
    return false;

  constexpr char digits[] = "0123456789abcdef";
  hex.reserve(length * 4);
  for (DWORD index = 0; index < length; ++index)
  {
    const unsigned value = path[index];
    hex.append(digits[(value >> 4) & 15]);
    hex.append(digits[value & 15]);
    hex.append(digits[(value >> 12) & 15]);
    hex.append(digits[(value >> 8) & 15]);
  }
  return true;
}

bool eval_python(const qstring &code, qstring &error)
{
  auto python = find_extlang_by_ext("py");
  if (python == nullptr || python->eval_snippet == nullptr)
  {
    error = "Enable IDAPython in this IDA installation.";
    return false;
  }
  return python->eval_snippet(code.c_str(), &error);
}

struct assay_t final : plugmod_t, event_listener_t
{
  bool has_view = false;
  struct call_handler_t final : action_handler_t
  {
    assay_t &owner;
    explicit call_handler_t(assay_t &plugin) : owner(plugin) {}
    action_state_t idaapi update(action_update_ctx_t *ctx) override
    {
      return supported(ctx) ? AST_ENABLE : AST_DISABLE;
    }
    int idaapi activate(action_activation_ctx_t *ctx) override
    {
      return supported(ctx) && owner.dispatch(0, ctx);
    }
  } call_handler{*this};

  assay_t()
  {
    if (!is_idaq())
      return;
    const action_desc_t action = ACTION_DESC_LITERAL_PLUGMOD(
        call_action, "从当前调用点仿真", &call_handler, this, nullptr,
        "载入被调函数和本次调用的参数", -1);
    if (register_action(action))
      hook_event_listener(HT_UI, this);
  }

  static bool supported(const action_ctx_base_t *ctx)
  {
    if (!ctx || (ctx->widget_type != BWN_DISASM && ctx->widget_type != BWN_PSEUDOCODE)
        || !inf_is_64bit() || PH.id != PLFM_386)
      return false;
    return ctx->widget_type == BWN_PSEUDOCODE
        || (ctx->widget_type == BWN_DISASM && ctx->cur_ea != BADADDR
            && is_code(get_flags(ctx->cur_ea)) && get_byte(ctx->cur_ea) == 0xe8);
  }

  ssize_t idaapi on_event(ssize_t code, va_list args) override
  {
    if (code == ui_finish_populating_widget_popup)
    {
      auto *widget = va_arg(args, TWidget *);
      auto *popup = va_arg(args, TPopupMenu *);
      auto *ctx = va_arg(args, const action_activation_ctx_t *);
      if (supported(ctx))
        attach_action_to_popup(widget, popup, call_action, "Assay/");
    }
    return 0;
  }

  ~assay_t() override
  {
    if (has_view)
    {
      const auto key = static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(this));
      qstring code, ignored;
      code.sprnt("__import__('assay.ida_entry', fromlist=['release_view']).release_view(%llu)", key);
      eval_python(code, ignored);
    }
  }

  bool idaapi run(size_t arg) override
  {
    return dispatch(arg, nullptr);
  }

  bool dispatch(size_t arg, const action_activation_ctx_t *ctx)
  {
    qstring path, code, error;
    if (!dll_path_hex(path))
    {
      msg("%s: cannot resolve the installation DLL.\n", product_name);
      return false;
    }
    code.sprnt("_assay_ns = {}\n"
               "exec(bytes.fromhex('%s'), _assay_ns)\n"
               "_assay_ns['mount'](bytes.fromhex('%s').decode('utf-16-le'))\n"
               "del _assay_ns\n", bootstrap_code_hex, path.c_str());
    if (arg != mount_only)
    {
      has_view = true;
      const auto key = static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(this));
      if (ctx)
      {
        qstring title, encoded;
        get_widget_title(&title, ctx->widget);
        for (size_t i = 0; i < title.length(); ++i)
          encoded.cat_sprnt("%02x", unsigned(static_cast<unsigned char>(title[i])));
        code.cat_sprnt("__import__('assay.ida_entry', fromlist=['open_call']).open_call("
                       "%llu, %llu, %d, bytes.fromhex('%s').decode())\n",
                       key, static_cast<unsigned long long>(ctx->cur_ea), int(ctx->widget_type), encoded.c_str());
      }
      else
        code.cat_sprnt("__import__('assay.ida_entry', fromlist=['run_view']).run_view(%llu)\n", key);
    }
    if (eval_python(code, error))
      return true;
    if (arg != mount_only && is_idaq())
      warning("%s: %s", product_name, error.c_str());
    else
      msg("%s: %s\n", product_name, error.c_str());
    return false;
  }
};

plugmod_t *idaapi init()
{
  return new assay_t;
}
}

plugin_t PLUGIN =
{
  IDP_INTERFACE_VERSION,
  PLUGIN_MULTI | PLUGIN_FIX,
  init,
  nullptr,
  nullptr,
  "Run and inspect a selected function or instruction range",
  "Select code in IDA, then open Assay.",
  product_name,
  "Alt-Shift-U",
};
