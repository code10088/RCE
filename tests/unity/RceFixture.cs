using System.IO;
using UnityEditor;
using UnityEditor.SceneManagement;
using UnityEngine;

public static class RceFixture {
    public static void Build() {
        var scene = EditorSceneManager.NewScene(NewSceneSetup.EmptyScene);
        var root = new GameObject("Android Root");
        var child = GameObject.CreatePrimitive(PrimitiveType.Cube);
        child.name = "Test Mesh";
        child.transform.SetParent(root.transform);
        child.transform.localPosition = new Vector3(1, 2, 3);
        var mat = new Material(Shader.Find("Unlit/Color")) { color = Color.cyan };
        AssetDatabase.CreateAsset(mat, "Assets/Test.mat");
        child.GetComponent<Renderer>().sharedMaterial = mat;
        PrefabUtility.SaveAsPrefabAsset(root, "Assets/Sample.prefab");
        EditorSceneManager.SaveScene(scene, "Assets/Stage.unity");
        File.WriteAllText("Assets/note.txt", "RCE Android fixture");
        AssetDatabase.Refresh();
        Directory.CreateDirectory("Build");
        var builds = new[] {
            new AssetBundleBuild { assetBundleName = "props.bundle",
                assetNames = new[] { "Assets/Sample.prefab", "Assets/note.txt", "Assets/Test.mat" } },
            new AssetBundleBuild { assetBundleName = "stage.bundle",
                assetNames = new[] { "Assets/Stage.unity" } }
        };
        if (!BuildPipeline.BuildAssetBundles("Build", builds, BuildAssetBundleOptions.ChunkBasedCompression,
                                             BuildTarget.Android))
            throw new System.Exception("Android build failed");
        Debug.Log("RCE_ANDROID_FIXTURE_OK");
    }
}
