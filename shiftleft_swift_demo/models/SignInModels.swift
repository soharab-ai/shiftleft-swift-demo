struct SignInModel: Sendable {
    let email: String
    let password: String
}

extension SignInModel: Encodable {
    nonisolated func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(email, forKey: .email)
        try container.encode(password, forKey: .password)
    }

    enum CodingKeys: String, CodingKey {
        case email
        case password
    }
}
