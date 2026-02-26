//
//  SceneDelegate.swift
//  shiftleft_swift_demo
//
//  Created by Niko Schmidt on 16.12.25.
//

import UIKit

class SceneDelegate: UIResponder, UIWindowSceneDelegate {

    var window: UIWindow?


    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options: UIScene.ConnectionOptions) {
        // Use this method to optionally configure and attach the UIWindow `window` to the provided UIWindowScene `scene`.
        // If using a storyboard, the `window` property will automatically be initialized and attached to the scene.
        // This delegate does not imply the connecting scene or session are new (see `application:configurationForConnectingSceneSession` instead).
        guard let _ = (scene as? UIWindowScene) else { return }

        // Handle deeplinks on app launch
        if let urlContext = options.urlContexts.first {
            handleDeeplink(urlContext.url)
        }
    }

    func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
        // Handle deeplinks when app is already running
        if let urlContext = URLContexts.first {
            handleDeeplink(urlContext.url)
        }
    }

    private func handleDeeplink(_ url: URL) {
        // Get the main view controller and pass the deeplink
        guard let windowScene = UIApplication.shared.connectedScenes.first as? UIWindowScene,
              let window = windowScene.windows.first,
              let mainVC = window.rootViewController as? MainViewController else {
            return
        }

        mainVC.set(deeplink: url)
    }

}

