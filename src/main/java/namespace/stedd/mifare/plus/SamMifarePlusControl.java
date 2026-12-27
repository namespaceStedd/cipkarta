package namespace.stedd.mifare.plus;

import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.CmdSystem;
import namespace.stedd.mifare.MifareReader;
import namespace.stedd.mifare.type.AuthenticationType;
import namespace.stedd.mifare.type.SamAnswer;
import namespace.stedd.mifare.type.SamKey;
import namespace.stedd.mifare.type.ValueTypeParameter;

import java.util.Arrays;

import static namespace.stedd.mifare.MifareCmd.computeAbsoluteBlockNumber;
import static namespace.stedd.mifare.plus.SamMifarePlusCommand.*;
import static namespace.stedd.mifare.type.DataProtection.*;

/**
 * Работа SAM-модуля с Mifare Plus.
 * @author Namespace Stedd
 */
public class SamMifarePlusControl extends CmdSystem {

    /**
     * Создание центра работы SAM-модуля с Mifare Plus.
     * @author Namespace Stedd
     * @param reader считыватель Mifare.
     */
    public SamMifarePlusControl(MifareReader reader) {
        super(reader);
    }

    /**
     * Управление аутентификацией.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param authType тип операции аутентификации (0x00 – первичная, 0x02 – последующая)
     * @param slType уровень безопасности карты (0x00 - SL1, 0x04 - SL2, 0x0C - SL3)
     * @param keyType тип ключа для аутентификации
     * @param sectorNumber номер сектора для аутентификации
     * @param keyNumber номер Mifare-ключа в SAM-модуле от 1 до 127
     *              (если равен 0x00 - сброс аутентификации карты)
     * @param keyVersion версия Mifare-ключа в SAM-модуле от 0 до 255
     * @param divInput входной вектор диверсификации ключа
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer authenticateSam(byte logicalChannel,
                                     AuthenticationType.SamMifarePlus authType,
                                     SlType slType, ValueTypeParameter keyType,
                                     int sectorNumber, byte keyNumber, byte keyVersion,
                                     byte[] divInput) {
        // LenCap[1] - длина блока характеристик считывателя (0..6, установить в 0);
        byte lenCap = 0x00;
        // PCDCap2[0..6] - блок характеристик считывателя (пока отсутствует);
        byte[] pcdCap2 = new byte[lenCap];
        // Получение ответа
        return this.getSamData(SAMMifarePlusAuthenticate, ExoCollection.mergeArrays(
                new byte[] {
                        (byte) Math.clamp(logicalChannel, 0, 3),
                        authType.getCode(slType),
                        keyType.getParameterValue(),
                        (byte) sectorNumber,
                        (byte) Math.clamp(keyNumber, 0, 127),
                        keyVersion,
                        lenCap
                },
                pcdCap2,
                new byte[] { (byte) divInput.length },
                divInput
        ));
    }

    /**
     * Управление аутентификацией.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param authType тип операции аутентификации (0x00 – первичная, 0x02 – последующая)
     * @param slType уровень безопасности карты (0x00 - SL1, 0x04 - SL2, 0x0C - SL3)
     * @param keyType тип ключа для аутентификации
     * @param sectorNumber номер сектора для аутентификации
     * @param keyNumber номер Mifare-ключа в SAM-модуле от 1 до 127
     *              (если равен 0x00 - сброс аутентификации карты)
     * @param keyVersion версия Mifare-ключа в SAM-модуле от 0 до 255
     * @param divInput входной вектор диверсификации ключа
     * @return успех аутентификации
     */
    public boolean authenticate(byte logicalChannel,
                                  AuthenticationType.SamMifarePlus authType,
                                  SlType slType, ValueTypeParameter keyType,
                                  int sectorNumber, byte keyNumber, byte keyVersion,
                                  byte[] divInput) {
        return this.authenticateSam(
                logicalChannel,
                authType,
                slType, keyType,
                sectorNumber, keyNumber, keyVersion,
                divInput
        ).isOk();
    }

    /**
     * Управление значениями, записанными в блоках.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param parameters прочие параметры запроса
     * @return ответ при работе с SAM-модулем
     */
    private SamAnswer valueOperation(byte logicalChannel, Mode encryptionMode, byte... parameters) {
        return this.getSamData(SAMMifarePlusValueOperation, ExoCollection.mergeArrays(
                new byte[] {
                        (byte) Math.clamp(logicalChannel, 0, 3),
                        encryptionMode.getOperationType(),
                        encryptionMode.getValue()
                },
                parameters
        ));
    }

    /**
     * Прибавление значения.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value значение, на которое требуется прирастить блок значения
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer incrementSam(byte logicalChannel, Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber, int value) {
        return this.valueOperation(
                logicalChannel,
                encryptionMode.copy(increment.getOperationType()),
                ExoCollection.mergeArrays(
                        new byte[] { (byte) sourceSectorNumber, (byte) sourceBlockNumber },
                        ExoNumber.toByteArray(value)
                )
        );
    }

    /**
     * Прибавление значения.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value значение, на которое требуется прирастить блок значения
     * @return успех прибавления значения
     */
    public boolean increment(byte logicalChannel, Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber, int value) {
        return this.incrementSam(logicalChannel, encryptionMode, sourceSectorNumber, sourceBlockNumber, value).isOk();
    }

    /**
     * Прибавление значения.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value значение, на которое требуется прирастить блок значения
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer incrementSam(byte logicalChannel, Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber, byte[] value) {
        return this.incrementSam(logicalChannel, encryptionMode, sourceSectorNumber, sourceBlockNumber, ExoNumber.toInteger(value));
    }

    /**
     * Прибавление значения.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value значение, на которое требуется прирастить блок значения
     * @return успех прибавления значения
     */
    public boolean increment(byte logicalChannel, Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber, byte[] value) {
        return this.incrementSam(logicalChannel, encryptionMode, sourceSectorNumber, sourceBlockNumber, value).isOk();
    }

    /**
     * Вычитание значения.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value значение, которое требуется вычесть из блока значения
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer decrementSam(byte logicalChannel, Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber, int value) {
        return this.valueOperation(
                logicalChannel,
                encryptionMode.copy(decrement.getOperationType()),
                ExoCollection.mergeArrays(
                        new byte[] { (byte) sourceSectorNumber, (byte) sourceBlockNumber },
                        ExoNumber.toByteArray(value)
                )
        );
    }

    /**
     * Вычитание значения.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value значение, которое требуется вычесть из блока значения
     * @return успех вычитания значения
     */
    public boolean decrement(byte logicalChannel, Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber, int value) {
        return this.decrementSam(logicalChannel, encryptionMode, sourceSectorNumber, sourceBlockNumber, value).isOk();
    }

    /**
     * Вычитание значения.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value значение, которое требуется вычесть из блока значения
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer decrementSam(byte logicalChannel, Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber, byte[] value) {
        return this.decrementSam(logicalChannel, encryptionMode, sourceSectorNumber, sourceBlockNumber, ExoNumber.toInteger(value));
    }

    /**
     * Вычитание значения.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value значение, которое требуется вычесть из блока значения
     * @return успех вычитания значения
     */
    public boolean decrement(byte logicalChannel, Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber, byte[] value) {
        return this.decrementSam(logicalChannel, encryptionMode, sourceSectorNumber, sourceBlockNumber, value).isOk();
    }

    /**
     * Запись данных из буфера переноса в блок.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param destinationSectorNumber номер сектора для записи
     * @param destinationBlockNumber номер блока для записи
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer transferSam(byte logicalChannel, Mode encryptionMode, int destinationSectorNumber, int destinationBlockNumber) {
        return this.valueOperation(logicalChannel, encryptionMode.copy(transfer.getOperationType()), (byte) destinationSectorNumber, (byte) destinationBlockNumber);
    }

    /**
     * Запись данных из буфера переноса в блок.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param destinationSectorNumber номер сектора для записи
     * @param destinationBlockNumber номер блока для записи
     * @return успех записи данных
     */
    public boolean transfer(byte logicalChannel, Mode encryptionMode, int destinationSectorNumber, int destinationBlockNumber) {
        return this.transferSam(logicalChannel, encryptionMode, destinationSectorNumber, destinationBlockNumber).isOk();
    }

    /**
     * Прибавление значения с последующей записью данных из буфера переноса в блок.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value значение, на которое требуется прирастить блок значения
     * @param destinationSectorNumber номер сектора для записи
     * @param destinationBlockNumber номер блока для записи
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer incrementTransferSam(byte logicalChannel, Mode encryptionMode,
                                       int sourceSectorNumber, int sourceBlockNumber,
                                       int value,
                                       int destinationSectorNumber, int destinationBlockNumber) {
        return this.valueOperation(
                logicalChannel,
                encryptionMode.copy(incrementTransfer.getOperationType()),
                ExoCollection.mergeArrays(
                        new byte[] { (byte) sourceSectorNumber, (byte) sourceBlockNumber },
                        ExoNumber.toByteArray(value),
                        new byte[] { (byte) destinationSectorNumber, (byte) destinationBlockNumber }
                )
        );
    }

    /**
     * Прибавление значения с последующей записью данных из буфера переноса в блок.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value значение, на которое требуется прирастить блок значения
     * @param destinationSectorNumber номер сектора для записи
     * @param destinationBlockNumber номер блока для записи
     * @return успех прибавления значения
     */
    public boolean incrementTransfer(byte logicalChannel, Mode encryptionMode,
                                       int sourceSectorNumber, int sourceBlockNumber,
                                       int value,
                                       int destinationSectorNumber, int destinationBlockNumber) {
        return this.incrementTransferSam(logicalChannel, encryptionMode, sourceSectorNumber, sourceBlockNumber, value, destinationSectorNumber, destinationBlockNumber).isOk();
    }

    /**
     * Прибавление значения с последующей записью данных из буфера переноса в блок.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value значение, на которое требуется прирастить блок значения
     * @param destinationSectorNumber номер сектора для записи
     * @param destinationBlockNumber номер блока для записи
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer incrementTransferSam(byte logicalChannel, Mode encryptionMode,
                                       int sourceSectorNumber, int sourceBlockNumber,
                                       byte[] value,
                                       int destinationSectorNumber, int destinationBlockNumber) {
        return this.incrementTransferSam(
                logicalChannel, encryptionMode,
                sourceSectorNumber, sourceBlockNumber,
                ExoNumber.toInteger(value),
                destinationSectorNumber, destinationBlockNumber
        );
    }

    /**
     * Прибавление значения с последующей записью данных из буфера переноса в блок.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value значение, на которое требуется прирастить блок значения
     * @param destinationSectorNumber номер сектора для записи
     * @param destinationBlockNumber номер блока для записи
     * @return успех прибавления значения
     */
    public boolean incrementTransfer(byte logicalChannel, Mode encryptionMode,
                                     int sourceSectorNumber, int sourceBlockNumber,
                                     byte[] value,
                                     int destinationSectorNumber, int destinationBlockNumber) {
        return this.incrementTransferSam(logicalChannel, encryptionMode, sourceSectorNumber, sourceBlockNumber, value, destinationSectorNumber, destinationBlockNumber).isOk();
    }

    /**
     * Вычитание значения с последующей записью данных из буфера переноса в блок.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value значение, которое требуется вычесть из блока значения
     * @param destinationSectorNumber номер сектора для записи
     * @param destinationBlockNumber номер блока для записи
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer decrementTransferSam(byte logicalChannel, Mode encryptionMode,
                                       int sourceSectorNumber, int sourceBlockNumber,
                                       int value,
                                       int destinationSectorNumber, int destinationBlockNumber) {
        return this.valueOperation(
                logicalChannel,
                encryptionMode.copy(decrementTransfer.getOperationType()),
                ExoCollection.mergeArrays(
                        new byte[] { (byte) sourceSectorNumber, (byte) sourceBlockNumber },
                        ExoNumber.toByteArray(value),
                        new byte[] { (byte) destinationSectorNumber, (byte) destinationBlockNumber }
                )
        );
    }

    /**
     * Вычитание значения с последующей записью данных из буфера переноса в блок.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value значение, которое требуется вычесть из блока значения
     * @param destinationSectorNumber номер сектора для записи
     * @param destinationBlockNumber номер блока для записи
     * @return успех вычитания значения
     */
    public boolean decrementTransfer(byte logicalChannel, Mode encryptionMode,
                                       int sourceSectorNumber, int sourceBlockNumber,
                                       int value,
                                       int destinationSectorNumber, int destinationBlockNumber) {
        return this.decrementTransferSam(logicalChannel, encryptionMode, sourceSectorNumber, sourceBlockNumber, value, destinationSectorNumber, destinationBlockNumber).isOk();
    }

    /**
     * Вычитание значения с последующей записью данных из буфера переноса в блок.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value значение, которое требуется вычесть из блока значения
     * @param destinationSectorNumber номер сектора для записи
     * @param destinationBlockNumber номер блока для записи
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer decrementTransferSam(byte logicalChannel, Mode encryptionMode,
                                       int sourceSectorNumber, int sourceBlockNumber,
                                       byte[] value,
                                       int destinationSectorNumber, int destinationBlockNumber) {
        return this.decrementTransferSam(
                logicalChannel, encryptionMode,
                sourceSectorNumber, sourceBlockNumber,
                ExoNumber.toInteger(value),
                destinationSectorNumber, destinationBlockNumber
        );
    }

    /**
     * Вычитание значения с последующей записью данных из буфера переноса в блок.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param value значение, которое требуется вычесть из блока значения
     * @param destinationSectorNumber номер сектора для записи
     * @param destinationBlockNumber номер блока для записи
     * @return успех вычитания значения
     */
    public boolean decrementTransfer(byte logicalChannel, Mode encryptionMode,
                                     int sourceSectorNumber, int sourceBlockNumber,
                                     byte[] value,
                                     int destinationSectorNumber, int destinationBlockNumber) {
        return this.decrementTransferSam(logicalChannel, encryptionMode, sourceSectorNumber, sourceBlockNumber, value, destinationSectorNumber, destinationBlockNumber).isOk();
    }

    /**
     * Запись данных блока значения в буфер переноса.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer restoreSam(byte logicalChannel, Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber) {
        return this.valueOperation(logicalChannel, encryptionMode.copy(restore.getOperationType()), (byte) sourceSectorNumber, (byte) sourceBlockNumber);
    }

    /**
     * Запись данных блока значения в буфер переноса.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными с правильным типом операции
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @return успех записи данных
     */
    public boolean restore(byte logicalChannel, Mode encryptionMode, int sourceSectorNumber, int sourceBlockNumber) {
        return this.restoreSam(logicalChannel, encryptionMode, sourceSectorNumber, sourceBlockNumber).isOk();
    }

    /**
     * Запрос поддержки виртуальных карт.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param iids идентификаторы инсталляции
     * @param duo массив информации о ключах SAM-модуля
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer virtualCardSupportSam(byte logicalChannel, byte[] iids, SamKey duo) {
        return this.virtualCardSupportSam(logicalChannel, iids, new SamKey[] { duo });
    }

    /**
     * Запрос поддержки виртуальных карт.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param iids идентификаторы инсталляции
     * @param duo массив информации о ключах SAM-модуля
     * @return расширенная информация о карте Mifare Plus с SAM-модулем
     */
    public CardPlusInfo.Sam virtualCardSupport(byte logicalChannel, byte[] iids, SamKey duo) {
        return CardPlusInfo.Sam.of(this.virtualCardSupportSam(logicalChannel, iids, duo).getData());
    }

    /**
     * Запрос поддержки виртуальных карт.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param iids идентификаторы инсталляции
     * @param duos массив информации о ключах SAM-модуля
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer virtualCardSupportSam(byte logicalChannel, byte[] iids, SamKey[] duos) {
        // IIDCount[1] – количество IID в команде;
        byte iidCount = (byte) (iids.length / 16 + 1);
        // LenCap[1] - длина блока характеристик считывателя (0..3, установить в 0);
        byte lenCap = 0x00;
        // PCDCap[LenCap] - блок характеристик считывателя (пока отсутствует);
        byte[] pcdCap = new byte[lenCap];
        // Получение ответа
        return this.getSamData(SAMMifarePlusVirtualCardSupport, ExoCollection.mergeArrays(
                new byte[] { (byte) Math.clamp(logicalChannel, 0, 3), iidCount },
                ExoCollection.leadToLength(16 * iidCount, iids),
                new byte[] { lenCap },
                pcdCap,
                new byte[] { (byte) duos.length },
                SamKey.toBytes(duos)
        ));
    }

    /**
     * Запрос поддержки виртуальных карт.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param iids идентификаторы инсталляции
     * @param duos массив информации о ключах SAM-модуля
     * @return расширенная информация о карте Mifare Plus с SAM-модулем
     */
    public CardPlusInfo.Sam virtualCardSupport(byte logicalChannel, byte[] iids, SamKey[] duos) {
        return CardPlusInfo.Sam.of(this.virtualCardSupportSam(logicalChannel, iids, duos).getData());
    }

    /**
     * Снятие выбора виртуальной карты.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer virtualCardDeselectSam(byte logicalChannel) {
        // Тип операции (0x00)
        byte operationType = 0x00;
        return this.getSamData(SAMMifarePlusVirtualCardSelect, (byte) Math.clamp(logicalChannel, 0, 3), operationType);
    }

    /**
     * Снятие выбора виртуальной карты.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @return успех снятия выбора
     */
    public boolean virtualCardDeselect(byte logicalChannel) {
        return this.virtualCardDeselectSam(logicalChannel).isOk();
    }

    /**
     * Выбор виртуальной карты.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param keyNumber номер записи ключа Virtual Card Select Key
     * @param keyVersion версия записи ключа Virtual Card Select Key
     * @param rndQ случайная последовательность, соответствующая записи о карте в SAM-модуле
     *             (получена в результате выполнения команды VirtualCardSupport)
     * @param divInput входной вектор диверсификации ключа
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer virtualCardSelectSam(byte logicalChannel, byte keyNumber, byte keyVersion, byte[] rndQ, byte[] divInput) {
        // Тип операции (0x01)
        byte operationType = 0x01;
        return this.getSamData(SAMMifarePlusVirtualCardSelect, ExoCollection.mergeArrays(
                new byte[] { (byte) Math.clamp(logicalChannel, 0, 3), operationType, keyNumber, keyVersion },
                ExoCollection.leadToLength(12, rndQ),
                new byte[] { (byte) divInput.length },
                divInput
        ));
    }

    /**
     * Выбор виртуальной карты.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param keyNumber номер записи ключа Virtual Card Select Key
     * @param keyVersion версия записи ключа Virtual Card Select Key
     * @param rndQ случайная последовательность, соответствующая записи о карте в SAM-модуле
     *             (получена в результате выполнения команды VirtualCardSupport)
     * @param divInput входной вектор диверсификации ключа
     * @return успех выбора
     */
    public boolean virtualCardSelect(byte logicalChannel, byte keyNumber, byte keyVersion, byte[] rndQ, byte[] divInput) {
        return this.virtualCardSelectSam(logicalChannel, keyNumber, keyVersion, rndQ, divInput).isOk();
    }

    /**
     * Чтение данных.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными
     * @param valueType тип читаемого значения
     * @param sectorNumber номер сектора, в котором нужно производить чтение
     * @param blockNumber номер блока, с которого требуется начать считывание данных
     * @param blocksCount количество блоков данных, которое нужно прочитать (1..3)
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer readDataSam(byte logicalChannel, Mode encryptionMode, ValueTypeParameter valueType, int sectorNumber, int blockNumber, int blocksCount) {
        return this.getSamData(SAMMifarePlusReadData,
                (byte) Math.clamp(logicalChannel, 0, 3), encryptionMode.getValue(), valueType.getParameterValue(),
                (byte) sectorNumber, (byte) blockNumber, (byte) Math.clamp(blocksCount, 1, 3)
        );
    }

    /**
     * Чтение данных.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными
     * @param valueType тип читаемого значения
     * @param sectorNumber номер сектора, в котором нужно производить чтение
     * @param blockNumber номер блока, с которого требуется начать считывание данных
     * @param blocksCount количество блоков данных, которое нужно прочитать (1..3)
     * @return прочитанный массив данных (1,2 или 3 блока)
     */
    public byte[] readData(byte logicalChannel, Mode encryptionMode, ValueTypeParameter valueType, int sectorNumber, int blockNumber, int blocksCount) {
        byte[] data = this.readDataSam(logicalChannel, encryptionMode, valueType, sectorNumber, blockNumber, blocksCount).getData();
        return Arrays.copyOfRange(data, Math.min(2, data.length), data.length);
    }

    /**
     * Запись данных.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными
     * @param valueType тип записываемого значения
     * @param sectorNumber номер сектора для записи
     * @param blockNumber номер начального блока для записи
     * @param data записываемый массив данных (1,2 или 3 блока)
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer writeDataSam(byte logicalChannel, Mode encryptionMode, ValueTypeParameter valueType, int sectorNumber, int blockNumber, byte[] data) {
        // Подсчёт количества записываемых блоков
        int blocksCount = Math.clamp(data.length / 16, 1, 3);
        // Запись данных
        return this.getSamData(SAMMifarePlusWriteData, ExoCollection.mergeArrays(
                new byte[] {
                        (byte) Math.clamp(logicalChannel, 0, 3),
                        encryptionMode.getValue(),
                        valueType.getParameterValue(),
                        (byte) sectorNumber, (byte) blockNumber, (byte) blocksCount
                },
                ExoCollection.leadToLength(16 * blocksCount, data)
        ));
    }

    /**
     * Запись данных.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param encryptionMode режим защиты обмена данными
     * @param valueType тип записываемого значения
     * @param sectorNumber номер сектора для записи
     * @param blockNumber номер начального блока для записи
     * @param data записываемый массив данных (1,2 или 3 блока)
     * @return успех записи
     */
    public boolean writeData(byte logicalChannel, Mode encryptionMode, ValueTypeParameter valueType, int sectorNumber, int blockNumber, byte[] data) {
        return this.writeDataSam(logicalChannel, encryptionMode, valueType, sectorNumber, blockNumber, data).isOk();
    }

    /**
     * Чтение нескольких блоков SL2.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param sectorNumber номер сектора, в котором нужно производить чтение
     * @param blockNumber номер блока, с которого требуется начать считывание данных
     * @param blocksCount количество читаемых блоков
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer multiBlockReadSam(byte logicalChannel, int sectorNumber, int blockNumber, int blocksCount) {
        return this.multiBlockReadSam(logicalChannel, computeAbsoluteBlockNumber(sectorNumber, blockNumber), blocksCount);
    }

    /**
     * Чтение нескольких блоков SL2.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param sectorNumber номер сектора, в котором нужно производить чтение
     * @param blockNumber номер блока, с которого требуется начать считывание данных
     * @param blocksCount количество читаемых блоков
     * @return прочитанный массив данных (1,2 или 3 блока)
     */
    public byte[] multiBlockRead(byte logicalChannel, int sectorNumber, int blockNumber, int blocksCount) {
        byte[] data = this.multiBlockReadSam(logicalChannel, sectorNumber, blockNumber, blocksCount).getData();
        return Arrays.copyOfRange(data, Math.min(2, data.length), data.length);
    }

    /**
     * Чтение нескольких блоков SL2.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param absBlockNo абсолютный номер блока
     * @param blocksCount количество читаемых блоков
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer multiBlockReadSam(byte logicalChannel, int absBlockNo, int blocksCount) {
        return this.getSamData(SAMMifarePlusMultiBlockRead, (byte) Math.clamp(logicalChannel, 0, 3), (byte) absBlockNo, (byte) blocksCount);
    }

    /**
     * Чтение нескольких блоков SL2.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param absBlockNo абсолютный номер блока
     * @param blocksCount количество читаемых блоков
     * @return прочитанный массив данных (1,2 или 3 блока)
     */
    public byte[] multiBlockRead(byte logicalChannel, int absBlockNo, int blocksCount) {
        byte[] data = this.multiBlockReadSam(logicalChannel, absBlockNo, blocksCount).getData();
        return Arrays.copyOfRange(data, Math.min(2, data.length), data.length);
    }

    /**
     * Запись нескольких блоков SL2.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param sectorNumber номер сектора для записи
     * @param blockNumber номер начального блока для записи
     * @param data массив данных для записи (1,2 или 3 блока)
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer multiBlockWriteSam(byte logicalChannel, int sectorNumber, int blockNumber, byte[] data) {
        return this.multiBlockWriteSam(logicalChannel, computeAbsoluteBlockNumber(sectorNumber, blockNumber), data);
    }

    /**
     * Запись нескольких блоков SL2.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param sectorNumber номер сектора для записи
     * @param blockNumber номер начального блока для записи
     * @param data массив данных для записи (1,2 или 3 блока)
     * @return ответ при работе с SAM-модулем
     */
    public boolean multiBlockWrite(byte logicalChannel, int sectorNumber, int blockNumber, byte[] data) {
        return this.multiBlockWriteSam(logicalChannel, sectorNumber, blockNumber, data).isOk();
    }

    /**
     * Запись нескольких блоков SL2.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param absBlockNo абсолютный номер блока
     * @param data массив данных для записи (1,2 или 3 блока)
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer multiBlockWriteSam(byte logicalChannel, int absBlockNo, byte[] data) {
        // Подсчёт количества записываемых блоков
        int blocksCount = Math.clamp(data.length / 16, 1, 3);
        // Запись данных
        return this.getSamData(SAMMifarePlusMultiBlockWrite, ExoCollection.mergeArrays(
                new byte[] { (byte) Math.clamp(logicalChannel, 0, 3), (byte) absBlockNo, (byte) blocksCount },
                ExoCollection.leadToLength(16 * blocksCount, data)
        ));
    }

    /**
     * Запись нескольких блоков SL2.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param absBlockNo абсолютный номер блока
     * @param data массив данных для записи (1,2 или 3 блока)
     * @return успех записи
     */
    public boolean multiBlockWrite(byte logicalChannel, int absBlockNo, byte[] data) {
        return this.multiBlockWriteSam(logicalChannel, absBlockNo, data).isOk();
    }

    /**
     * Запись данных персонализации в карту.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param valueType тип записываемого значения
     * @param sectorNumber номер сектора
     *                     (используется при записи блока данных или ключа, относящегося к определенному сектору)
     * @param blockNumber номер блока
     *                    (используется при записи блока данных или ключа, относящегося к определенному блоку в секторе)
     * @param keyNumber номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVersion версия Mifare-ключа в SAM-модуле от 0 до 255
     * @param div входной вектор диверсификации ключа
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer writePersoSam(byte logicalChannel, ValueTypeParameter valueType,
                                int sectorNumber, int blockNumber,
                                byte keyNumber, byte keyVersion, byte[] div) {
        return this.writePersoSam(logicalChannel, valueType, computeAbsoluteBlockNumber(sectorNumber, blockNumber), keyNumber, keyVersion, div);
    }

    /**
     * Запись данных персонализации в карту.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param valueType тип записываемого значения
     * @param sectorNumber номер сектора
     *                     (используется при записи блока данных или ключа, относящегося к определенному сектору)
     * @param blockNumber номер блока
     *                    (используется при записи блока данных или ключа, относящегося к определенному блоку в секторе)
     * @param keyNumber номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVersion версия Mifare-ключа в SAM-модуле от 0 до 255
     * @param div входной вектор диверсификации ключа
     * @return успех записи
     */
    public boolean writePerso(byte logicalChannel, ValueTypeParameter valueType,
                                int sectorNumber, int blockNumber,
                                byte keyNumber, byte keyVersion, byte[] div) {
        return this.writePersoSam(logicalChannel, valueType, sectorNumber, blockNumber, keyNumber, keyVersion, div).isOk();
    }

    /**
     * Запись данных персонализации в карту.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param valueType тип записываемого значения
     * @param absBlockNo абсолютный номер блока
     * @param keyNumber номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVersion версия Mifare-ключа в SAM-модуле от 0 до 255
     * @param div входной вектор диверсификации ключа
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer writePersoSam(byte logicalChannel, ValueTypeParameter valueType, int absBlockNo, byte keyNumber, byte keyVersion, byte[] div) {
        return this.getSamData(SAMMifarePlusWritePerso, ExoCollection.mergeArrays(new byte[] {
                (byte) Math.clamp(logicalChannel, 0, 3),
                valueType.getParameterValue(),
                (byte) absBlockNo,
                (byte) Math.clamp(keyNumber, 0, 127),
                keyVersion,
                (byte) div.length
        }, div));
    }

    /**
     * Запись данных персонализации в карту.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param valueType тип записываемого значения
     * @param absBlockNo абсолютный номер блока
     * @param keyNumber номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVersion версия Mifare-ключа в SAM-модуле от 0 до 255
     * @param div входной вектор диверсификации ключа
     * @return успех записи
     */
    public boolean writePerso(byte logicalChannel, ValueTypeParameter valueType, int absBlockNo, byte keyNumber, byte keyVersion, byte[] div) {
        return this.writePersoSam(logicalChannel, valueType, absBlockNo, keyNumber, keyVersion, div).isOk();
    }

    /**
     * Поиск релейной атаки.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param keyNumber номер записи ключа Proximity Check Key
     * @param keyVersion версия записи ключа Proximity Check Key
     * @param divInput входной вектор диверсификации ключа
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer proximityCheckSam(byte logicalChannel, byte keyNumber, byte keyVersion, byte[] divInput) {
        return this.getSamData(SAMMifarePlusProximityCheck, ExoCollection.mergeArrays(new byte[] {
                (byte) Math.clamp(logicalChannel, 0, 3),
                keyNumber,
                keyVersion,
                (byte) divInput.length
        }, divInput));
    }

    /**
     * Поиск релейной атаки.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param keyNumber номер записи ключа Proximity Check Key
     * @param keyVersion версия записи ключа Proximity Check Key
     * @param divInput входной вектор диверсификации ключа
     * @return показатель отсутствия релейной атаки
     */
    public boolean proximityCheck(byte logicalChannel, byte keyNumber, byte keyVersion, byte[] divInput) {
        return this.proximityCheckSam(logicalChannel, keyNumber, keyVersion, divInput).isOk();
    }

    /**
     * Персонализация карты.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer commitPersoSam(byte logicalChannel) {
        // PassPhrase[4] – константное выражение для защиты от случайной персонализации
        byte[] passPhrase = { 0x21,0x43,0x65, (byte) 0x87 };
        // Персонализация
        return this.getSamData(SAMMifarePlusCommitPerso, ExoCollection.mergeArrays((byte) Math.clamp(logicalChannel, 0, 3), passPhrase));
    }

    /**
     * Персонализация карты.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @return успех персонализации
     */
    public boolean commitPerso(byte logicalChannel) {
        return this.commitPersoSam(logicalChannel).isOk();
    }

    /**
     * Смена ключа.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param answerMacIncluding включение MAC в ответ
     * @param keyType тип ключа
     * @param sectorNumber номер сектора
     * @param keyNumber номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVersion версия Mifare-ключа в SAM-модуле от 0 до 255
     * @param divInput входной вектор диверсификации ключа
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer changeKeySam(byte logicalChannel, boolean answerMacIncluding,
                               ValueTypeParameter keyType, int sectorNumber,
                               byte keyNumber, byte keyVersion, byte[] divInput) {
        return this.getSamData(SAMMifarePlusChangeKey, ExoCollection.mergeArrays(new byte[] {
                (byte) Math.clamp(logicalChannel, 0, 3),
                (byte) (answerMacIncluding ? 0x01 : 0x00),
                keyType.getParameterValue(),
                (byte) sectorNumber,
                (byte) Math.clamp(keyNumber, 0, 127),
                keyVersion,
                (byte) divInput.length
        }, divInput));
    }

    /**
     * Смена ключа.
     * @author Namespace Stedd
     * @param logicalChannel логический канал от 0 до 3
     * @param answerMacIncluding включение MAC в ответ
     * @param keyType тип ключа
     * @param sectorNumber номер сектора
     * @param keyNumber номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVersion версия Mifare-ключа в SAM-модуле от 0 до 255
     * @param divInput входной вектор диверсификации ключа
     * @return успех смены ключа
     */
    public boolean changeKey(byte logicalChannel, boolean answerMacIncluding,
                               ValueTypeParameter keyType, int sectorNumber,
                               byte keyNumber, byte keyVersion, byte[] divInput) {
        return this.changeKeySam(logicalChannel, answerMacIncluding, keyType, sectorNumber, keyNumber, keyVersion, divInput).isOk();
    }

}
