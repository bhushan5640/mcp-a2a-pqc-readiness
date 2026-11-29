"""Observer must reject HRR, missing key_share, and offered ClientHello input."""
import importlib.util,pathlib,unittest
s=importlib.util.spec_from_file_location('runner',pathlib.Path(__file__).with_name('runner.py'));m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
class WireObserver(unittest.TestCase):
 def test_final_group(self):
  self.assertEqual(m.selected('0|127.0.0.1|127.0.0.1|'+'ab'*32+'|0x11ec||')[0]['group'],'X25519MLKEM768')
 def test_hrr_not_selection(self):
  self.assertEqual(m.selected('0|server|client|'+m.HRR+'|0x11ec||'),[])
 def test_missing_group_unknown(self):
  self.assertEqual(m.selected('0|server|client|'+'ab'*32+'|||'),[])
 def test_no_offered_list_fallback(self):
  self.assertEqual(m.selected('ClientHello supported_groups: X25519MLKEM768, X25519'),[])
 def test_p256_hybrid_code(self):
  self.assertEqual(m.selected('0|s|c|'+'ab'*32+'|4587||')[0]['group'],'SecP256r1MLKEM768')
 def test_target_join_excludes_other_stream(self):
  rows=[{'tcp_stream':'1','server_ip':'1.1.1.1','server_random':'aa','group':'X25519'},{'tcp_stream':'2','server_ip':'2.2.2.2','server_random':'bb','group':'X25519MLKEM768'}]
  text='1|1.1.1.1||target.example|h2|443\n2|2.2.2.2||unrelated.example|h2|443'
  self.assertEqual([r['tcp_stream'] for r in m.attribute_selected(rows,text,'https://target.example/mcp')],['1'])
 def test_wrong_port_excluded(self):
  self.assertEqual(m.attribute_selected([{'tcp_stream':'1','server_ip':'1.1.1.1','server_random':'aa'}],'1|1.1.1.1||target.example||8443','https://target.example/mcp'),[])
 def sample_measurement(self):
  return {'capture_lossless':True,'tcp_attempts':[{'tcp_stream':'1','server_ip':'1.1.1.1','server_port':443}], 'selected_groups':[{'tcp_stream':'1','server_ip':'1.1.1.1','group':'X25519MLKEM768'}],'tls':{'certificate_verified':True}}
 def test_capture_loss_prevents_negotiated_claim(self):
  row=self.sample_measurement();row['capture_lossless']=False;m.enforce_measurement_gate(row,'1.1.1.1',443)
  self.assertFalse(row['measurement_valid']);self.assertIsNone(row['negotiated_group'])
 def test_multiple_target_flows_invalidates_measurement(self):
  row=self.sample_measurement();row['tcp_attempts'].append({'tcp_stream':'2','server_ip':'1.1.1.1','server_port':443});m.enforce_measurement_gate(row,'1.1.1.1',443)
  self.assertFalse(row['measurement_valid']);self.assertIsNone(row['negotiated_group'])
 def test_wire_selection_without_tls_completion_is_unknown(self):
  row=self.sample_measurement();row['tls']={};m.enforce_measurement_gate(row,'1.1.1.1',443)
  self.assertTrue(row['measurement_valid']);self.assertIsNone(row['negotiated_group'])
 def test_unrelated_syn_flow_does_not_contaminate_target(self):
  row=self.sample_measurement();row['tcp_attempts'].append({'tcp_stream':'2','server_ip':'2.2.2.2','server_port':443});m.enforce_measurement_gate(row,'1.1.1.1',443)
  self.assertTrue(row['measurement_valid']);self.assertEqual(row['negotiated_group'],'X25519MLKEM768')
if __name__=='__main__':unittest.main()
