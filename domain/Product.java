package CVE.com.example.Security.App.domain;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

@Entity
@Table(name = "product")
public class Product {

    @Setter
    @Getter
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Setter
    @Getter
    @Column(nullable = false, unique = true)
    private String name;

    @Setter
    private String cpe;
    @Setter
    private String keyword;

    public String getCpe() { return cpe; }

    public String getKeyword() { return keyword; }

}
