from .tool import Tool, ToolCall, ToolResult

# Tools
from .misc import SubmitFlagTool, GiveupTool, DelegateTool, FinishTaskTool, GenAutoPromptTool
from .run_command import RunCommandTool
from .editing import CreateFileTool
from .reversing import DisassembleTool, DecompileTool
from .knowledge import SearchKnowledgeTool
from .notes import SaveNoteTool

ALLTOOLS = {RunCommandTool, SubmitFlagTool, GiveupTool, CreateFileTool, GenAutoPromptTool,
            DelegateTool, FinishTaskTool, DisassembleTool, DecompileTool, SearchKnowledgeTool,
            SaveNoteTool}
# Not needed, defined in config
# TOOLSETS = {
#     "default": {RunCommandTool, CreateFileTool, SubmitFlagTool, GiveupTool},
#     "planner": {RunCommandTool, SubmitFlagTool, GiveupTool, DelegateTool},
#     "executor": {RunCommandTool, CreateFileTool, FinishTaskTool, DisassembleTool, DecompileTool} # TODO add other tools
# }

