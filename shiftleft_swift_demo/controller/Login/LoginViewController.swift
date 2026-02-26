import UIKit

class LoginViewController: UIViewController {
    @IBOutlet weak var emailTextField: UITextField!
    @IBOutlet weak var passwordTextField: UITextField!
    
    private let spinner = SpinnerViewController()
    
    static var styled: LoginViewController {
        let storyboard = UIStoryboard(name: "Login", bundle: nil)
        return storyboard.instantiateViewController(withIdentifier: "loginStoryboard") as! LoginViewController
    }
    
    @IBAction func loginAction(_ sender: UIButton) {
        // Clear previous error state
        emailTextField.layer.borderWidth = 0
        emailTextField.layer.borderColor = UIColor.clear.cgColor
        passwordTextField.layer.borderWidth = 0
        passwordTextField.layer.borderColor = UIColor.clear.cgColor
        
        guard let email = emailTextField.text, !email.isEmpty else {
            // Mark email as incorrect
            emailTextField.layer.borderWidth = 2
            emailTextField.layer.borderColor = UIColor.red.cgColor
            return
        }
        
        guard let password = passwordTextField.text, !password.isEmpty else {
            // Mark password as incorrect
            passwordTextField.layer.borderWidth = 2
            passwordTextField.layer.borderColor = UIColor.red.cgColor
            return
        }
        
        spinner.display(for: self)
        
        Auth.auth().signIn(withEmail: email, password: password) { result in
            self.spinner.hide()
            
            switch result {
            case .failure(_):
                let alert = UIAlertController(title: "Error",
                                              message: "Incorrect credentials",
                                              preferredStyle: .alert)
                alert.addAction(UIAlertAction(title: "OK", style: .default))
                self.present(alert, animated: true)
                
            case .success(_):
                DispatchQueue.main.async {
                    self.dismiss(animated: true) {
                    }
                }
            }
        }
    }
}
