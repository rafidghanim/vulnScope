# Adding a JavaFX Page

Pages use constructor-injected controllers and FXML without `fx:controller`.

## 1. Create the controller

Place `ExampleController.java` in `src/main/java/com/vulnscope/controller`:

```java
package com.vulnscope.controller;

import javafx.fxml.FXML;
import javafx.scene.control.Label;

public final class ExampleController {
    @FXML private Label messageLabel;
    private final String message;

    public ExampleController(String message) { this.message = message; }

    @FXML private void initialize() { messageLabel.setText(message); }
}
```

Keep HTTP, persistence, regex, crawl, and report algorithms in services/scanners, not this class.

## 2. Create FXML

Add `src/main/resources/fxml/example.fxml`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<?import javafx.scene.control.Label?>
<?import javafx.scene.layout.VBox?>
<VBox xmlns="http://javafx.com/javafx/21"
      xmlns:fx="http://javafx.com/fxml/1" spacing="12">
    <Label text="Example" styleClass="page-heading"/>
    <Label fx:id="messageLabel" styleClass="body-copy"/>
</VBox>
```

Do not add `fx:controller`; `MainController` calls `loader.setController(controller)`.

## 3. Register navigation

Add a sidebar `Button` to `main.fxml` with an `onAction`, then add the corresponding `@FXML` method in `MainController`:

```java
@FXML private void showExample() {
    load("example.fxml", new ExampleController("Ready"), "Example", "Example");
}
```

The final string must match the sidebar button text for active styling. Add dependencies through the controller constructor from `ServiceRegistry` or navigation callbacks; do not create a second registry.

## 4. Reuse CSS and state correctly

Use classes from `application.css`. If the page needs selected scan/site context, pass the existing `ScanSelectionContext` and query by scan ID. Do not maintain a separate global selection.

## 5. Node-typed FXML properties

Never write a string attribute where JavaFX expects a `Node`:

```xml
<!-- Invalid: TableView.placeholder is a Node -->
<TableView placeholder="Nothing here."/>
```

Use nested object syntax:

```xml
<TableView>
    <placeholder>
        <Label text="Nothing here." styleClass="muted-small"/>
    </placeholder>
</TableView>
```

The same principle applies to object, collection, enum, and complex properties: use a compatible literal only when FXMLLoader supports that type; otherwise construct the object in nested FXML or configure it in the controller.

## 6. Test

Add the route name to `NavigationFxmlSmokeTest`, verify every `fx:id` field and `onAction` method, run `ResourceIntegrityTest`, and manually navigate to/from the page with `mvn javafx:run`.

Expected result: a fresh controller/page is created on navigation, dependencies are explicit, the shell replaces `contentPane`, and no `FXMLLoader` exception occurs.
