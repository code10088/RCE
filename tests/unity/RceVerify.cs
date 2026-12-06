using UnityEditor;
using UnityEditor.SceneManagement;
using UnityEngine;

public static class RceVerify {
    static void Check(Transform parent, Material expected) {
        var child = parent.Find("Test Mesh");
        if (!child || child.localPosition != new Vector3(1,2,3)
            || !child.GetComponent<MeshFilter>().sharedMesh
            || child.GetComponent<MeshRenderer>().sharedMaterial != expected)
            throw new System.Exception("Child transform, mesh or material missing");
    }

    public static void Run() {
        var mat = AssetDatabase.LoadAssetAtPath<Material>("Assets/Material/Test.mat");
        var prefab = AssetDatabase.LoadAssetAtPath<GameObject>("Assets/GameObject/Sample.prefab");
        var note = AssetDatabase.LoadAssetAtPath<TextAsset>("Assets/TextAsset/note.txt");
        if (!mat || !prefab || !note || note.text != "RCE Android fixture")
            throw new System.Exception("Asset import failed");
        Check(prefab.transform, mat);
        var scene = EditorSceneManager.OpenScene("Assets/Scenes/buildplayer-stage.unity");
        Check(GameObject.Find("Android Root").transform, mat);
        Debug.Log("RCE_VERIFY_OK " + scene.name + " " + mat.name + " " + prefab.name);
    }
}
