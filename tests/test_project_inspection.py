import json
from pathlib import Path
import shutil
import struct
import sys
from tempfile import TemporaryDirectory
import unittest
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from static import addressables, bundle_check, editor_check, scene_index


class ProjectInspection(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.assets = self.root/"Assets"
        self.assets.mkdir()

    def test_catalog_from_unity_addressables_serializer(self):
        shutil.copyfile(Path(__file__).parent/"unity/addressables-v2.bin", self.assets/"catalog.bin")
        r = addressables.inventory(self.assets)
        self.assertEqual(r["unsupported"],[])
        row, = r["bundles"]
        self.assertEqual(row["expected"], dict(crc=197736874, size=20654, hash="0123456789abcdef0123456789abcdef"))
        self.assertEqual(row["affected_assets"], ["Assets/Main.prefab"])
        self.assertEqual(row["status"], "missing")
        (self.assets/"props.bundle").write_bytes(b"old")
        row, = addressables.inventory(self.assets)["bundles"]
        self.assertEqual(row["status"], "version_mismatch")

    def test_crc_uncompressed_contents(self):
        payload=b"serialized objects"
        table=bytes(16)+struct.pack(">IIIH",1,len(payload),len(payload),0)
        prefix=b"UnityFS\0"+struct.pack(">I",7)+b"5.x.x\0test\0"
        size=(len(prefix)+20+15)//16*16
        header=prefix+struct.pack(">QIII",size+len(table)+len(payload),len(table),len(table),64)
        f=self.assets/"data.bundle"
        f.write_bytes(header.ljust(size,b"\0")+table+payload)
        self.assertEqual(bundle_check.crc(f),zlib.crc32(payload))
        self.assertFalse(bundle_check.compare(f, dict(crc=23))["crc"])

    def test_scene_event_evidence(self):
        gid = "a"*32
        (self.assets/"Menu.cs.meta").write_text("guid: "+gid)
        (self.assets/"Menu.unity").write_text("""%YAML 1.1
--- !u!1 &1
GameObject:
  m_Name: Menu
--- !u!4 &2
Transform:
  m_GameObject: {fileID: 1}
  m_Father: {fileID: 0}
--- !u!1 &3
GameObject:
  m_Name: Play
--- !u!4 &4
Transform:
  m_GameObject: {fileID: 3}
  m_Father: {fileID: 2}
--- !u!114 &5
MonoBehaviour:
  m_GameObject: {fileID: 3}
  m_Script: {fileID: 11500000, guid: GUID, type: 3}
  m_OnClick:
    m_PersistentCalls:
      m_Calls:
      - m_Target: {fileID: 5}
        m_TargetAssemblyTypeName: Game.Menu, Game
        m_MethodName: Open
""".replace("GUID",gid))
        links=dict(component_types=[dict(assembly="Game", type="Game.Menu", guid=gid, file_id=11500000)])
        evidence = self.root/"report.json"
        method = dict(name="Game.Menu$$Open", assembly="Game", stage="样本一致",unique=True,id="123")
        evidence.write_text(json.dumps(dict(methods=[method])))
        index=scene_index.inspect(self.root,links,evidence)
        row, = index["components"]
        self.assertEqual(row["object"],"Menu/Play")
        self.assertEqual(row["scripts"],["Assets/Menu.cs"])
        self.assertEqual(row["events"][0]["stage"],"样本一致")
        evidence.write_text(json.dumps(dict(methods=[method,dict(method,id="other")])))
        self.assertEqual(scene_index.inspect(self.root,links,evidence)["components"][0]["events"][0]["stage"],"候选有歧义")

    def test_missing_editor_preserves_unverified(self):
        result = editor_check.inspect(self.root,self.root,"2021.3.45f2",self.root/"unknown.exe",30)
        self.assertEqual(result["status"],"unverified")

