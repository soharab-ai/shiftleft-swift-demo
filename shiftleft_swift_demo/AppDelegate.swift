//
//  AppDelegate.swift
//  iostest
//
//  Created by Niko Schmidt on 16.12.25.
//

import UIKit

@main
class AppDelegate: UIResponder, UIApplicationDelegate {


    var window: UIWindow?

    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        // Override point for customization after application launch.

        print("App launched with options: \(String(describing: launchOptions))")

        if Auth.auth().signedIn {
            let mainViewController = MainViewController.styled
            window?.rootViewController = mainViewController
        }
        else {
            let loginViewController = LoginViewController.styled
            window?.rootViewController = loginViewController
        }
        window?.makeKeyAndVisible()
        return true
    }
}

