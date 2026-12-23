"""Read-only activity summary for dedicated strict test databases; no query text/secrets."""
import asyncio,json,time
from pathlib import Path
import asyncpg
LAB=Path(__file__).resolve().parents[1]
async def main():
 start=time.monotonic()
 url=(LAB/'work/postgres/url.txt').read_text().strip().replace('postgresql+asyncpg://','postgresql://')
 connection=await asyncpg.connect(url,timeout=15)
 try:
  assert await connection.fetchval('SELECT current_database()')=='aegisx_test'
  rows=await connection.fetch("SELECT datname,state,wait_event_type,wait_event,round(extract(epoch from clock_timestamp()-query_start))::int AS seconds FROM pg_stat_activity WHERE datname LIKE 'aegisx_strict_%' ORDER BY datname,pid")
  print(json.dumps({'connect_seconds':round(time.monotonic()-start,3),'activity':[dict(row) for row in rows]},indent=2))
 finally:await connection.close()
asyncio.run(main())
