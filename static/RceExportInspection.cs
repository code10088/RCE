using System;
using System.IO;
using System.Collections.Generic;
using UnityEditor;
using UnityEditor.SceneManagement;
using UnityEngine;

namespace Rce.ProjectInspection {
    public static class ExportInspection {
        [Serializable] class SceneResult {
            public string path, error;
            public bool opened;
            public List<string> missingComponents = new List<string>();
        }
        [Serializable] class Result {
            public string version = Application.unityVersion;
            public List<SceneResult> scenes = new List<SceneResult>();
        }
        public static void Inspect() {
            var result = new Result();
            foreach (string guid in AssetDatabase.FindAssets("t:Scene", new [] {"Assets"})) {
                var row = new SceneResult { path = AssetDatabase.GUIDToAssetPath(guid) };
                result.scenes.Add(row);
                try {
                    var scene = EditorSceneManager.OpenScene(row.path, OpenSceneMode.Single);
                    row.opened = scene.IsValid() && scene.isLoaded;
                    foreach (var root in scene.GetRootGameObjects())
                        foreach (var t in root.GetComponentsInChildren<Transform>(true))
                            foreach (var component in t.GetComponents<Component>())
                                if (!component) {
                                    var parts = new Stack<string>();
                                    for (var parent = t; parent; parent = parent.parent) parts.Push(parent.name);
                                    row.missingComponents.Add(string.Join("/", parts.ToArray()));
                                }
                } catch (Exception e) { row.error = e.Message; }
            }
            File.WriteAllText(Environment.GetEnvironmentVariable("RCE_INSPECTION_RESULT"), JsonUtility.ToJson(result, true));
        }
    }
}
