package backend;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "*")
public class AuthController {

    @Autowired
    private UserRepository repo;

    @Autowired
    private JavaMailSender mailSender;

    private Map<String, User> tempUsers = new ConcurrentHashMap<>();
    private Map<String, String> otpStorage = new ConcurrentHashMap<>();
    private Map<String, Long> otpExpiryMap = new ConcurrentHashMap<>();

    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody LoginRequest req) {
        try {
            String email = req.getEmail().trim().toLowerCase();
            String password = req.getPassword().trim();

            Optional<User> existing = repo.findByEmail(email);
            if (existing.isPresent() && existing.get().isVerified()) {
                return ResponseEntity.badRequest().body(Map.of("message", "User already exists"));
            }

            String otp = String.valueOf((int) (Math.random() * 900000) + 100000);
            User tempUser = new User();
            tempUser.setEmail(email);
            tempUser.setPassword(password);
            tempUser.setRole("student");
            tempUser.setVerified(false);

            tempUsers.put(email, tempUser);
            otpStorage.put(email, otp);
            otpExpiryMap.put(email, System.currentTimeMillis() + (5 * 60 * 1000));

            SimpleMailMessage message = new SimpleMailMessage();
            message.setFrom("ScholarHub <kavitisrikrishna86@gmail.com>");
            message.setTo(email);
            message.setSubject("ScholarHub OTP Verification");
            message.setText("Your OTP is: " + otp);
            mailSender.send(message);

            return ResponseEntity.ok(Map.of("message", "OTP sent to " + email));
        } catch (Exception e) {
            e.printStackTrace();
            return ResponseEntity.status(500).body(Map.of("message", "Register error: " + e.getMessage()));
        }
    }

    @PostMapping("/verify-otp")
    public ResponseEntity<?> verifyOtp(@RequestBody OtpRequest req) {

        String email = req.getEmail();
        String otp = req.getOtp();

        try {
            if (!otpStorage.containsKey(email)) {
                return ResponseEntity.badRequest().body(Map.of("message", "OTP not found"));
            }

            if (!otpExpiryMap.containsKey(email)) {
                return ResponseEntity.badRequest().body(Map.of("message", "OTP expired"));
            }

            if (System.currentTimeMillis() > otpExpiryMap.get(email)) {
                otpStorage.remove(email);
                otpExpiryMap.remove(email);
                tempUsers.remove(email);
                return ResponseEntity.badRequest().body(Map.of("message", "OTP expired"));
            }

            if (!otpStorage.get(email).equals(otp)) {
                return ResponseEntity.badRequest().body(Map.of("message", "Invalid OTP"));
            }

            User user = tempUsers.get(email);

            user.setVerified(true);
            repo.save(user);

            // Send congratulation email
            sendCongratulationEmail(user);

            otpStorage.remove(email);
            otpExpiryMap.remove(email);
            tempUsers.remove(email);

            return ResponseEntity.ok(Map.of("message", "Verified Successfully"));

        } catch (Exception e) {
            e.printStackTrace();
            return ResponseEntity.status(500).body(Map.of("message", "Error: " + e.getMessage()));
        }
    }

    private void sendCongratulationEmail(User user) {
        try {
            String username = user.getEmail().contains("@") ? user.getEmail().split("@")[0] : user.getEmail();
            SimpleMailMessage message = new SimpleMailMessage();
            message.setFrom("ScholarHub <kavitisrikrishna86@gmail.com>");
            message.setTo(user.getEmail());
            message.setSubject("Welcome to ScholarHub - Account Verified!");
            message.setText("Congratulations " + username + "!\n\nYour account has been successfully verified. Welcome to ScholarHub!\n\nYou can now login at: http://localhost:8081");
            mailSender.send(message);
        } catch (Exception e) {
            e.printStackTrace();
            // Don't throw exception, just log it
        }
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest req) {
        try {
            if (req.getEmail() == null || req.getPassword() == null) {
                return ResponseEntity.badRequest().body(Map.of("message", "Email and password are required"));
            }

            Optional<User> userOpt = repo.findByEmail(req.getEmail().trim().toLowerCase());
            if (userOpt.isEmpty()) {
                return ResponseEntity.badRequest().body(Map.of("message", "User not registered"));
            }

            User user = userOpt.get();
            if (!user.isVerified()) {
                return ResponseEntity.badRequest().body(Map.of("message", "Verify OTP first"));
            }

            if (!user.getPassword().equals(req.getPassword())) {
                return ResponseEntity.badRequest().body(Map.of("message", "Invalid credentials"));
            }

            UserDto userDto = new UserDto(user.getId(), user.getEmail(), user.getRole());

            return ResponseEntity.ok(Map.of(
                "message", "Login successful",
                "user", userDto
            ));
        } catch (Exception e) {
            e.printStackTrace();
            return ResponseEntity.status(500).body(Map.of("message", "Login error: " + e.getMessage()));
        }
    }
}
