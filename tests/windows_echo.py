"""Two loopback echo sockets for the private Debian OpenSSH test fixture."""
import asyncio


async def echo(reader, writer):
    try:
        while packet := await asyncio.wait_for(reader.read(4096), 15):
            writer.write(packet)
            await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


async def run():
    async with await asyncio.start_server(echo, "127.0.0.1", 0) as v4, \
               await asyncio.start_server(echo, "::1", 0) as v6:
        print(v4.sockets[0].getsockname()[1], v6.sockets[0].getsockname()[1], flush=True)
        await asyncio.gather(v4.serve_forever(), v6.serve_forever())


if __name__ == "__main__":
    asyncio.run(run())
