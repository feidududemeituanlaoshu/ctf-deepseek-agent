from .tool import Tool, ToolCall, ToolResult

# Tools
from .misc import SubmitFlagTool, GiveupTool, DelegateTool, FinishTaskTool, GenAutoPromptTool
from .run_command import RunCommandTool
from .editing import CreateFileTool
from .reversing import DisassembleTool, DecompileTool
from .knowledge import SearchKnowledgeTool
from .notes import SaveNoteTool
from .blackboard_tools import BlackboardTool, SearchTraceTool
from .jobs import JobTool
from .interactive_session import InteractiveSessionTool
from .browser_tool import BrowserTool
from .dialogue_tool import TargetDialogueTool
from .source_audit import SourceAuditTool

ALLTOOLS = {RunCommandTool, SubmitFlagTool, GiveupTool, CreateFileTool, GenAutoPromptTool,
            DelegateTool, FinishTaskTool, DisassembleTool, DecompileTool, SearchKnowledgeTool,
            SaveNoteTool, BlackboardTool, SearchTraceTool, JobTool, InteractiveSessionTool,
            BrowserTool, TargetDialogueTool, SourceAuditTool}
# Not needed, defined in config
# TOOLSETS = {
#     "default": {RunCommandTool, CreateFileTool, SubmitFlagTool, GiveupTool},
#     "planner": {RunCommandTool, SubmitFlagTool, GiveupTool, DelegateTool},
#     "executor": {RunCommandTool, CreateFileTool, FinishTaskTool, DisassembleTool, DecompileTool} # TODO add other tools
# }

