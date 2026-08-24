import asyncio
import json
import os
import uuid
import logging
from typing import Optional, Callable

logger = logging.getLogger("nexus.container")

CONTAINER_IMAGE = "aegiscore-runner"
CONTAINER_NAME_PREFIX = "aegiscore-mission-"

async def ensure_image():
    proc = await asyncio.create_subprocess_exec(
        "docker", "image", "inspect", CONTAINER_IMAGE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    await proc.communicate()
    if proc.returncode != 0:
        logger.info(f"Building container image {CONTAINER_IMAGE}...")
        proc = await asyncio.create_subprocess_exec(
            "docker", "build", "-t", CONTAINER_IMAGE, "-f", "container/Dockerfile.runner", ".",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await proc.communicate()
        if proc.returncode != 0:
            raise RuntimeError("Failed to build container image")

async def create_mission_container(mission_id: str) -> str:
    name = f"{CONTAINER_NAME_PREFIX}{mission_id}"
    proc = await asyncio.create_subprocess_exec(
        "docker", "run", "-d",
        "--name", name,
        "--network", "host",
        "--rm",
        CONTAINER_IMAGE,
        "sleep", "infinity",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, _ = await proc.communicate()
    container_id = stdout.decode().strip()
    logger.info(f"Created container {name} ({container_id})")
    return container_id

async def exec_in_container(container_id: str, command: str, timeout: int = 300, callback: Optional[Callable] = None) -> dict:
    exec_cmd = ["docker", "exec", container_id, "sh", "-c", command]
    proc = await asyncio.create_subprocess_exec(
        *exec_cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    stdout_chunks = []
    stderr_chunks = []

    async def read_stream(stream, collection, label):
        while True:
            line = await stream.readline()
            if not line:
                break
            decoded = line.decode(errors="replace")
            collection.append(decoded)
            if callback:
                await callback(decoded)

    try:
        await asyncio.wait_for(
            asyncio.gather(
                read_stream(proc.stdout, stdout_chunks, "stdout"),
                read_stream(proc.stderr, stderr_chunks, "stderr"),
            ),
            timeout=timeout,
        )
        await proc.wait()
    except asyncio.TimeoutError:
        proc.kill()
        return {"stdout": "".join(stdout_chunks), "stderr": f"TIMEOUT after {timeout}s", "return_code": -1}

    return {
        "stdout": "".join(stdout_chunks),
        "stderr": "".join(stderr_chunks),
        "return_code": proc.returncode if proc.returncode is not None else -1,
    }

async def destroy_container(container_id: str):
    proc = await asyncio.create_subprocess_exec(
        "docker", "rm", "-f", container_id,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    await proc.communicate()
    logger.info(f"Destroyed container {container_id}")

async def destroy_mission_containers(mission_id: str):
    name = f"{CONTAINER_NAME_PREFIX}{mission_id}"
    proc = await asyncio.create_subprocess_exec(
        "docker", "rm", "-f", name,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    await proc.communicate()
