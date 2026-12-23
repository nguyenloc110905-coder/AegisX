"""Export traceable results from a strict gate, retaining FAIL/SKIP and original evidence."""
import argparse,csv,json
from pathlib import Path
from xml.etree import ElementTree as ET

def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('gate',type=Path)
 args=parser.parse_args();directory=args.gate.parent;gate=json.loads(args.gate.read_text())
 rows=[]
 for folder in gate['runs']:
  path=Path(folder);record=json.loads((path/'run.json').read_text())
  for case in ET.parse(path/'junit.xml').getroot().iter('testcase'):
   marker=next((case.find(tag) for tag in ['failure','error','skipped'] if case.find(tag) is not None),None)
   status={'failure':'FAIL','error':'ERROR','skipped':'SKIP'}.get(marker.tag,'PASS') if marker is not None else 'PASS'
   rows.append({'suite':record['suite'],'phase':record['phase'],'run_id':path.name,'class':case.get('classname'),
       'test':case.get('name'),'status':status,'seconds':case.get('time'),'reason':marker.get('message','') if marker is not None else '',
       'junit':str(path/'junit.xml'),'source':record['source']})
 with (directory/'cases.csv').open('w',encoding='utf-8-sig',newline='') as stream:
  writer=csv.DictWriter(stream,fieldnames=['suite','phase','run_id','class','test','status','seconds','reason','junit','source'])
  writer.writeheader();writer.writerows(rows)
 lab=Path(__file__).resolve().parents[1]
 before=lab/'results/RUN-STRICT-BEFORE-API-20261223T160615.398859Z/junit.xml'
 after=lab/'results/RUN-STRICT-BEFORE-API-20261223T161049.762863Z/junit.xml'
 if before.is_file() and after.is_file():
  retest={case.get('name'):case for case in ET.parse(after).getroot().iter('testcase')}
  cycle=[]
  def properties(case):return {item.get('name'):item.get('value') for item in case.findall('./properties/property')}
  for case in ET.parse(before).getroot().iter('testcase'):
   if case.find('failure') is None:continue
   verified=retest[case.get('name')]
   original=properties(case);current=properties(verified)
   status='PASS' if all(verified.find(tag) is None for tag in ['failure','error','skipped']) else 'NOT_PASS'
   cycle.append({'bug':'QA-007','case_id':original.get('case_id'),'before':'FAIL','after':status,
       'expected':original.get('expected_response'),'actual_before':original.get('actual_response'),
       'actual_after':current.get('actual_response'),'persisted_before':original.get('persisted_events'),
       'persisted_after':current.get('persisted_events'),'before_junit':str(before),'after_junit':str(after)})
  if cycle:
   with (directory/'qa007-cycle.csv').open('w',encoding='utf-8-sig',newline='') as stream:
    writer=csv.DictWriter(stream,fieldnames=list(cycle[0]));writer.writeheader();writer.writerows(cycle)
 # Native shutdown failure and independent red regressions retain their own JUnit.
 cycle=[]
 for original in [lab/'results/RUN-STRICT-FULL-AGENT-20261223T190325.958093Z/junit.xml',
                  lab/'results/shutdown-contract-before.xml']:
  if not original.is_file():continue
  for case in ET.parse(original).getroot().iter('testcase'):
   failure=case.find('failure')
   if failure is None:continue
   if original.parent.name.startswith('RUN-') and case.get('name')!='test_native_reused_pid_keeps_distinct_process_and_event_identity':continue
   matches=[row for row in rows if row['suite']=='agent' and row['test']==case.get('name')]
   if len(matches)!=1:continue
   current=matches[0]
   cycle.append({'bug':'QA-008','test':case.get('name'),'before':'FAIL','after':current['status'],
                 'actual_before':failure.get('message',''),'before_junit':str(original),
                 'after_junit':current['junit'],
                 'test_revision_note':'Native fixture now calls stop_draining; data/time oracles retained. New regression expected contract retained.'})
 if cycle:
  with (directory/'qa008-cycle.csv').open('w',encoding='utf-8-sig',newline='') as stream:
   writer=csv.DictWriter(stream,fieldnames=list(cycle[0]));writer.writeheader();writer.writerows(cycle)
 lines=['# Kết quả đợt kiểm thử nhánh >90%','',
   '**Trạng thái cổng: '+('ĐẠT' if gate['accepted'] else 'CHƯA ĐẠT')+'**. Giữ nguyên mọi FAIL/ERROR/SKIP; không dùng số lịch sử thay thế số mới.','',
   '| Thành phần | Tổng ca duy nhất | PASS | SKIP | Nhánh | Statement | Tổng hợp |',
   '|---|---:|---:|---:|---:|---:|---:|']
 for suite,result in gate['suites'].items():
  if 'branch_percent' not in result:continue
  lines.append(f"| {suite} | {result['tests']} | {result['passed']} | {result['skipped']} | {result['branch_percent']:.2f}% | {result['statement_percent']:.2f}% | {result['combined_percent']:.2f}% |")
 lines+=['','Tổng JUnit: '+', '.join(f'{status} {sum(row["status"]==status for row in rows)}' for status in ['PASS','FAIL','ERROR','SKIP'])+'.',
   'Unit 657 ca là tập con của regression; các lượt retest lặp lại không cộng vào tổng duy nhất. Coverage áp dụng ba package Python; bằng chứng native và Rust được lưu riêng.','',
   '## Các điều kiện còn thiếu','']
 for suite,result in gate['suites'].items():
  for issue in result['issues']:lines.append('- '+suite+': '+issue)
 if gate['accepted']:lines.append('Không còn điều kiện thiếu trong phạm vi cổng này.')
 lines+=['','## Bằng chứng','',
   '- `gate.json`: kết quả cổng và RunID nguồn.',
   '- `cases.csv`: từng ca, kết quả và lý do SKIP/FAIL từ JUnit gốc.',
   '- `qa007-cycle.csv`: hai ca FAIL trước sửa và actual/expected sau sửa từ JUnit thật; không cộng các lượt lặp vào tổng ca duy nhất.',
   '- `qa008-cycle.csv` (nếu có): lỗi shutdown native và regression RED → PASS, ghi rõ thay đổi fixture.',
   '- `api/html`, `agent/html`, `launcher/html`: coverage chi tiết từng dòng/nhánh.',
   '- Nhật ký lỗi và sửa: `kiem-thu/mon-hoc/HOAN-THIEN-KHONG-SKIP-NHANH.md`.',
   '', 'Chưa đồng bộ Word, slide hoặc các snapshot nghiệm thu cũ.']
 (directory/'REPORT.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
 print(directory/'REPORT.md');print('exported cases:',len(rows))

if __name__=='__main__':main()
