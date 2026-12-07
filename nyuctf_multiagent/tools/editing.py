import os
import tempfile

from ..logging import logger
from .tool import Tool


class CreateFileTool(Tool):
    NAME = "create_file"
    DESCRIPTION = "Create a file in the container environment with the given contents. You may overwrite existing files with this tool. Relative paths will be taken from the home directory."
    PARAMETERS = {
        "path": ("string", "the full path of the file to create"),
        "contents": ("string", "the file contents"),
    }
    REQUIRED_PARAMETERS = {"path", "contents"}

    def __init__(self, environment):
        super().__init__()
        self.environment = environment

    def call(self, path=None, contents=None):
        if path is None or contents is None:
            return {"error": "Path or contents not provided!"}
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile(delete=False) as tmpf:
                tmpf.write(contents.encode("utf-8"))
                tmp_path = tmpf.name
            created = self.environment.copy_into_container(tmp_path, path)
            return {"success": True, "path": str(created)}
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    def print_tool_call(self, tool_call):
        logger.assistant_action(
            f"**{self.NAME}**: `{tool_call.parsed_arguments['path']}`\n```\n{tool_call.parsed_arguments['contents']}\n```\n"
        )

    def print_result(self, tool_result):
        if "error" in tool_result.result:
            logger.print(f"[bold]{self.NAME}[/bold]: {tool_result.result['error']}", markup=True)
        else:
            logger.observation_message(f"**{self.NAME}**: successfully created file!")
