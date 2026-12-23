"""Read-only Windows VM planning inventory; no installation or system changes."""
import ctypes,json,os,shutil,sys
from ctypes import wintypes
if sys.platform!='win32':raise SystemExit('Windows host inventory only')
class Memory(ctypes.Structure):
 _fields_=[('length',wintypes.DWORD),('load',wintypes.DWORD)]+[(name,ctypes.c_ulonglong) for name in ['total','available','page_total','page_available','virtual_total','virtual_available','extended']]
memory=Memory();memory.length=ctypes.sizeof(memory)
if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)):raise ctypes.WinError()
print(json.dumps({'logical_cpus':os.cpu_count(),'physical_ram_gib':round(memory.total/2**30,2),
 'available_ram_gib':round(memory.available/2**30,2),
 'disk_free_gib':{drive:round(shutil.disk_usage(drive).free/2**30,2) for drive in ['C:\\','D:\\']}},indent=2))
